# PIF Zygisk engine

Built-in Play Integrity Fix payload for the A-side module. The spoofing engine
comes from [VD171/COPG-VD](https://github.com/VD171/COPG-VD) (AGPL-3.0-or-later):
JNI `android.os.Build` field rewriting (`motor_jni`), per-process property
remapping (`motor_prop_hook` + `prop_method: "mmap"`), and the MediaDrm hook.
`spoof_module.cpp` keeps the upstream copyright header.

Local additions on top of the upstream sources:

- Profile and switches are read through the Zygisk root companion instead of
  `/data/adb/COPG-VD/COPG-VD.json`, so the config stays under
  `/data/misc/keystore/ommega/data/` (written by the panel as
  `pif_engine.json` in COPG-VD field format).
- `attest_roots.cpp` ports the existing `vendor_required_attestation_certificates`
  array hook (certs come from the companion as well).
- `patch_sync` keeps `Build.VERSION.SECURITY_PATCH` in sync with the live
  `ro.build.version.security_patch` property in every app process.
- The version policy reads `COPG-VD-Settings.spoof_version` from the config
  text (`force` / `rom` / `never`).
