#!/system/bin/sh
# 开机阶段补齐属性，让属性与证书口径一致。
#
#   1. Build 描述族：ro.build.{description,product,tags,type}、ro.system.build.{tags,type}、
#      ro.product.system.model、ro.build.version.real_security_patch；
#      并删除 ro.product.{odm,vendor,product,system_ext}.{model,brand,manufacturer,device,name}
#   2. 启动链配套：warranty_bit、verifiedbooterror/verifyerrorpart、veritymode.managed、
#      vendor.boot.*
#
# 数据源：remote_identity（来源/装置一致时才用）→ PIF profile；都没有则跳过。
# ro.boot.vbmeta.{avb_version,hash_alg,size,invalidate_on_error} 只记录不修改。
# 日志：$LOG_DIR/daemon.log。关闭：config 里 props_unify: off

MODDIR=${OMMEGA_MODDIR:-$(cd "${0%/*}" 2>/dev/null && pwd)}
[ -z "$MODDIR" ] && MODDIR=$PWD
TARGET_DIR=/data/misc/keystore/ommega
TARGET_CONF=$TARGET_DIR/config
LOG_DIR=$TARGET_DIR/logs
LOG_FILE=$LOG_DIR/daemon.log
PIF_PROFILE_JSON=$TARGET_DIR/data/pif_fingerprint.json
ID_FILE=$TARGET_DIR/remote_identity

debug_on() {
  _v=$(grep -iE '^[[:space:]]*(debug_logging|debug|verbose)[[:space:]]*:' "$TARGET_CONF" 2>/dev/null | head -n1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r' | tr 'A-Z' 'a-z')
  case "$_v" in
    1|true|yes|on) return 0 ;;
  esac
  return 1
}

log() {
  debug_on || return 0
  mkdir -p "$LOG_DIR" 2>/dev/null
  printf '%s [INFO] attrs: %s\n' "$(date -u '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE" 2>/dev/null
  return 0
}

# resetprop 优先用模块自带的那份（libs/<abi>/resetprop）
rp() {
  _abi=$(getprop ro.product.cpu.abi 2>/dev/null)
  if [ -n "$_abi" ] && [ -x "$MODDIR/libs/$_abi/resetprop" ]; then
    "$MODDIR/libs/$_abi/resetprop" "$@"
  elif command -v resetprop >/dev/null 2>&1; then
    resetprop "$@"
  else
    return 1
  fi
}

flag_off() {
  _v=$(grep -iE "^[[:space:]]*$1[[:space:]]*:" "$TARGET_CONF" 2>/dev/null | head -n1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r' | tr 'A-Z' 'a-z')
  case "$_v" in
    0|off|false|no) return 0 ;;
  esac
  return 1
}

# 只改已经存在的属性：新建属性会在 prop_area 里占用新条目
has_prop() {
  [ -n "$(getprop "$1" 2>/dev/null)" ]
}

# 与 patch_policy 一致：补丁日期统一归一成 YYYY-MM-01
patch_day() {
  _raw=$(printf '%s' "$1" | tr -cd '0-9')
  case ${#_raw} in
    8) printf '%s-%s-01' "$(printf '%s' "$_raw" | cut -c1-4)" "$(printf '%s' "$_raw" | cut -c5-6)" ;;
    6) printf '%s-%s-01' "$(printf '%s' "$_raw" | cut -c1-4)" "$(printf '%s' "$_raw" | cut -c5-6)" ;;
    *) printf '' ;;
  esac
}

conf_val() {
  sed -n "s/^[[:space:]]*$1[[:space:]]*:[[:space:]]*//p" "$TARGET_CONF" 2>/dev/null | head -n1 | tr -d '\r'
}

id_val() {
  sed -n "s/^$1=//p" "$ID_FILE" 2>/dev/null | head -n1
}

# ---------------------------------------------------------------- Build 描述族
unify_build_props() {
  _fp=""
  _model=""
  _sp=""

  if [ -f "$ID_FILE" ]; then
    _iu=$(id_val source_url)
    _idv=$(id_val source_device_id)
    _cu=$(conf_val url)
    _cd=$(conf_val device_id)
    if [ -n "$_iu" ] && [ "$_iu" = "$_cu" ] && [ -n "$_idv" ] && [ "$_idv" = "$_cd" ]; then
      _fp=$(id_val fingerprint)
      _model=$(id_val model)
    fi
  fi

  # PIF profile："spoof_build": false 视为关闭，字段缺省按开处理
  if [ -z "$_fp" ] && [ -f "$PIF_PROFILE_JSON" ]; then
    case "$(sed -n 's/.*"spoof_build"[[:space:]]*:[[:space:]]*\(true\|false\).*/\1/p' "$PIF_PROFILE_JSON" 2>/dev/null | head -n1)" in
      false) : ;;
      *)
        _fp=$(sed -n 's/.*"fingerprint"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$PIF_PROFILE_JSON" 2>/dev/null | head -n1)
        _model=$(sed -n 's/.*"model"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$PIF_PROFILE_JSON" 2>/dev/null | head -n1)
        ;;
    esac
  fi

  # 补丁日期独立于指纹来源，但跟 patch_policy 一样受 spoof_props 约束
  if [ -f "$PIF_PROFILE_JSON" ]; then
    case "$(sed -n 's/.*"spoof_props"[[:space:]]*:[[:space:]]*\(true\|false\).*/\1/p' "$PIF_PROFILE_JSON" 2>/dev/null | head -n1)" in
      false) : ;;
      *) _sp=$(sed -n 's/.*"security_patch"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$PIF_PROFILE_JSON" 2>/dev/null | head -n1) ;;
    esac
  fi

  if [ -n "$_fp" ]; then
    # brand/product/device:release/id/incremental:type/tags
    _brand=${_fp%%/*}
    _after=${_fp#*/}
    _prod=${_after%%/*}
    _rest=${_after#*/}
    _rest2=${_rest#*:}
    _rel=${_rest2%%/*}
    _rest3=${_rest2#*/}
    _bid=${_rest3%%/*}
    _rest4=${_rest3#*/}
    _inc=${_rest4%%:*}
    _tt=${_rest4#*:}
    _typ=${_tt%%/*}
    _tags=${_tt#*/}
    [ "$_tags" = "$_tt" ] && _tags=release-keys
    [ -n "$_typ" ] || _typ=user

    [ -n "$_prod" ] && has_prop ro.build.product && rp ro.build.product "$_prod"
    [ -n "$_bid" ] && has_prop ro.build.description && \
      rp ro.build.description "$_prod-$_typ $_rel $_bid $_inc $_tags"
    has_prop ro.build.tags && rp ro.build.tags "$_tags"
    has_prop ro.build.type && rp ro.build.type "$_typ"
    has_prop ro.system.build.tags && rp ro.system.build.tags "$_tags"
    has_prop ro.system.build.type && rp ro.system.build.type "$_typ"
    [ -n "$_model" ] && has_prop ro.product.system.model && rp ro.product.system.model "$_model"

    # 分区级命名空间：只覆盖已存在的属性，不删。
    # 删除会在 prop_area 里留下空槽（可被检测），覆盖只是原地改值。
    _fp_model=${_model:-$(getprop ro.product.model 2>/dev/null)}
    _fp_brand=${_brand:-$(getprop ro.product.brand 2>/dev/null)}
    _fp_dev=${_devname:-$(getprop ro.product.device 2>/dev/null)}
    _fp_name=${_prod:-$(getprop ro.product.name 2>/dev/null)}
    _fp_mfr=$(getprop ro.product.manufacturer 2>/dev/null)
    for _part in odm vendor product system_ext; do
      for _pair in "brand=$_fp_brand" "device=$_fp_dev" "manufacturer=$_fp_mfr" \
                   "model=$_fp_model" "name=$_fp_name"; do
        _k=${_pair%%=*}
        _v=${_pair#*=}
        [ -n "$_v" ] || continue
        has_prop "ro.product.$_part.$_k" && rp "ro.product.$_part.$_k" "$_v" 2>/dev/null
      done
    done
    unset _fp_model _fp_brand _fp_dev _fp_name _fp_mfr _pair _k _v
    log "build props <- $_prod/$_model ($_typ/$_tags)"
  fi
  if [ -n "$_sp" ]; then
    _spday=$(patch_day "$_sp")
    [ -n "$_spday" ] && has_prop ro.build.version.real_security_patch && \
      rp ro.build.version.real_security_patch "$_spday"
    unset _spday
  fi
  unset _fp _model _sp _brand _after _prod _rest _rest2 _rel _rest3 _bid _rest4 _inc _tt _typ _tags _part _fld _iu _idv _cu _cd
}

# ---------------------------------------------------------------- 启动链配套
unify_boot_state() {
  _bs=$(getprop ro.boot.verifiedbootstate 2>/dev/null)
  _ds=$(getprop ro.boot.vbmeta.device_state 2>/dev/null)
  case "$_bs" in green|yellow|orange|red) ;; *) _bs=green ;; esac
  case "$_ds" in locked|unlocked) ;; *) _ds=locked ;; esac

  has_prop vendor.boot.verifiedbootstate && rp vendor.boot.verifiedbootstate "$_bs"
  has_prop vendor.boot.vbmeta.device_state && rp vendor.boot.vbmeta.device_state "$_ds"
  has_prop vendor.boot.veritymode && rp vendor.boot.veritymode enforcing
  for _vm in vendor.boot.mode vendor.boot.bootmode; do
    [ "$(getprop "$_vm" 2>/dev/null)" = recovery ] && rp "$_vm" unknown
  done

  # 声明 unlocked 时不动保修位与错误位
  if [ "$_ds" = locked ]; then
    for _wb in ro.boot.warranty_bit ro.vendor.warranty_bit ro.vendor.boot.warranty_bit ro.warranty_bit; do
      has_prop "$_wb" && rp "$_wb" 0
    done
    rp --delete ro.boot.verifiedbooterror 2>/dev/null
    rp --delete ro.boot.verifyerrorpart 2>/dev/null
    has_prop ro.boot.veritymode.managed && rp ro.boot.veritymode.managed yes
  fi
  unset _bs _ds _vm _wb
}

# ---------------------------------------------------------------- 入口
flag_off props_unify && { log "props_unify=off，跳过"; exit 0; }

unify_build_props
unify_boot_state

if debug_on; then
  log "selfcheck desc=$(getprop ro.build.description 2>/dev/null | tr -d '\r') tags=$(getprop ro.build.tags 2>/dev/null) type=$(getprop ro.build.type 2>/dev/null)"
  log "selfcheck real_sp=$(getprop ro.build.version.real_security_patch 2>/dev/null) warranty=$(getprop ro.boot.warranty_bit 2>/dev/null) vendor_state=$(getprop vendor.boot.verifiedbootstate 2>/dev/null) vendor_dev=$(getprop vendor.boot.vbmeta.device_state 2>/dev/null)"
  log "selfcheck avb=$(getprop ro.boot.vbmeta.avb_version 2>/dev/null) size=$(getprop ro.boot.vbmeta.size 2>/dev/null) alg=$(getprop ro.boot.vbmeta.hash_alg 2>/dev/null) managed=$(getprop ro.boot.veritymode.managed 2>/dev/null)"
fi
exit 0
