#pragma once

#include <jni.h>
#include <string>
#include <vector>

namespace ommega_roots {

// Patches AssetManager.nativeGetResourceStringArray so the vendor attestation
// roots array also returns the provided certificates. Returns true when the
// method entry was replaced in this process.
bool install(JNIEnv *env, const std::vector<std::string> &certs, bool verbose = false);

}  // namespace ommega_roots
