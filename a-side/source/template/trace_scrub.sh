#!/system/bin/sh
# 日志痕迹处理：persist.log.tag.* 静音自身 tag；定期删除 ANR / tombstone 中提及本模块的行。
# 不清 logcat 缓冲区（清空本身是痕迹，且影响其它进程）。单文件超过 8MB 跳过。
# 关闭：config 里 trace_scrub: off

MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -z "$MODDIR" ] && MODDIR=$PWD
CONF=/data/misc/keystore/ommega/config

log() { echo "[trace] $*"; }

flag_off() {
  _v=$(grep -iE "^[[:space:]]*$1[[:space:]]*:" "$CONF" 2>/dev/null | head -n1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r' | tr 'A-Z' 'a-z')
  case "$_v" in
    0|off|false|no) return 0 ;;
  esac
  return 1
}

flag_off trace_scrub && { log "config 里关掉了，跳过"; exit 0; }

# resetprop 用模块自己带的那份（跟 post-fs-data.sh 同一套：libs/<abi>/resetprop）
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

# 1. 源头静音
muted=0
for t in ommega Ommega ommega-boot ommega-cli injector keymint soterta pathmask daemon-injector kmod-loader; do
  rp persist.log.tag.$t S 2>/dev/null && muted=$((muted + 1))
done
log "已静音 $muted 个 tag"

# 2. 痕迹清理
PAT='ommega\|Ommega\|pathmask\|daemon-injector\|kmod-loader\|soterta'
scrub_once() {
  n=0
  for f in /data/anr/anr_* /data/anr/traces.txt /data/tombstones/tombstone_*; do
    [ -f "$f" ] || continue
    # 超过 8MB 的不碰：tombstone 单个数 MB，每轮整文件重写没必要，代价也不小
    _sz=$(stat -c %s "$f" 2>/dev/null)
    [ -n "$_sz" ] && [ "$_sz" -gt 8388608 ] && continue
    grep -q "$PAT" "$f" 2>/dev/null || continue
    sed -i "/$PAT/d" "$f" 2>/dev/null && n=$((n + 1))
  done
  [ "$n" -gt 0 ] && log "清理了 $n 个痕迹文件"
}

# 开机后先来一遍，之后每 30 分钟一次
(
  i=0
  while [ $i -lt 150 ]; do
    [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && break
    i=$((i + 1))
    sleep 2
  done
  while true; do
    scrub_once
    sleep 1800
  done
) &

log "已启动"
exit 0
