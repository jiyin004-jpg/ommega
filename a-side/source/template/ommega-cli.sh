#!/system/bin/sh
# Run a one-shot ommega command (PIF / RKP panel actions) with the matching ABI.
MOD=${OMMEGA_MODDIR:-/data/adb/modules/ommega}
abi=$(getprop ro.product.cpu.abi 2>/dev/null)
[ -n "$abi" ] || abi=$(uname -m 2>/dev/null)
case "$abi" in
  arm64*|aarch64*) abi=arm64-v8a ;;
  armeabi*|armv7*) abi=armeabi-v7a ;;
  x86_64*) abi=x86_64 ;;
  i?86|x86) abi=x86 ;;
  *) echo "unsupported ABI: $abi" >&2; exit 1 ;;
esac
exec "$MOD/libs/$abi/ommega-inject" "$@"
