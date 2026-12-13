#!/system/bin/sh
# 把 GMS / 商店等进程加入 Magisk DenyList（只加列表项，不改「强制执行」开关）。
# 关闭：config 里 denylist: off。KernelSU / APatch 无等价命令，直接跳过。

MODDIR=${OMMEGA_MODDIR:-$(cd "${0%/*}" 2>/dev/null && pwd)}
[ -z "$MODDIR" ] && MODDIR=$PWD
CONF=/data/misc/keystore/ommega/config

TAG=denylist
debug_on() {
  _v=$(grep -iE '^[[:space:]]*(debug_logging|debug|verbose)[[:space:]]*:' "$CONF" 2>/dev/null | head -n1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r' | tr 'A-Z' 'a-z')
  case "$_v" in
    1|true|yes|on) return 0 ;;
  esac
  return 1
}

log() {
  debug_on || return 0
  mkdir -p /data/misc/keystore/ommega/logs 2>/dev/null
  printf '%s [INFO] %s: %s\n' "$(date -u '+%Y-%m-%d %H:%M:%S')" "$TAG" "$*" \
    >> /data/misc/keystore/ommega/logs/daemon.log 2>/dev/null
  return 0
}


flag_off() {
  _v=$(grep -iE "^[[:space:]]*$1[[:space:]]*:" "$CONF" 2>/dev/null | head -n1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r' | tr 'A-Z' 'a-z')
  case "$_v" in
    0|off|false|no) return 0 ;;
  esac
  return 1
}

flag_off denylist && { log "config 里关掉了，跳过"; exit 0; }

if ! command -v magisk >/dev/null 2>&1; then
  log "没有 magisk 命令（KernelSU / APatch），隐藏列表请在管理器里配"
  exit 0
fi

# DenyList 不可用（Zygisk 未开）时安静退出
have=$(magisk --denylist ls 2>/dev/null) || { log "DenyList 不可用，跳过"; exit 0; }

# 强制执行开启时不添加 GMS
if magisk --denylist status >/dev/null 2>&1; then
  log "DenyList 强制执行是开的，按约定不加 GMS（避免掉 Zygisk 注入）"
  exit 0
fi

# 每行「包名 进程名」，GMS 按进程分别列入
ENTRIES="com.google.android.gms com.google.android.gms
com.google.android.gms com.google.android.gms.unstable
com.google.android.gms com.google.android.gms.persistent
com.google.android.gms com.google.android.gms.ui
com.google.android.gms com.google.android.gms:snet
com.google.android.gsf com.google.android.gsf
com.android.vending com.android.vending
com.android.vending com.android.vending:background
com.android.vending com.android.vending:quick_launch
io.github.vvb2060.keyattestation io.github.vvb2060.keyattestation
gr.nikolasspyr.integritycheck gr.nikolasspyr.integritycheck"

printf '%s\n' "$ENTRIES" | while read -r _pkg _proc; do
  [ -n "$_pkg" ] || continue
  printf '%s\n' "$have" | grep -qxF "$_pkg|$_proc" && continue
  if magisk --denylist add "$_pkg" "$_proc" >/dev/null 2>&1; then
    log "add $_pkg/$_proc"
  fi
done

log "同步完成（强制执行保持原样）"
exit 0
