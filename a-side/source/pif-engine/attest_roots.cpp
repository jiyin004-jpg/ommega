#include "attest_roots.hpp"

#include <android/log.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace ommega_roots {
namespace {

// com.android.internal.R.array.vendor_required_attestation_certificates
constexpr jint VENDOR_ROOTS_ARRAY = 0x01070137;
constexpr const char *METHOD_NAME = "nativeGetResourceStringArray";
constexpr const char *METHOD_SIGNATURE = "(JI)[Ljava/lang/String;";
constexpr const char *ASSET_MANAGER_CLASS = "android/content/res/AssetManager";

constexpr size_t ART_METHOD_ACCESS_FLAGS_OFFSET = 0x04;
constexpr size_t ART_METHOD_DATA_OFFSET = 0x10;
#ifdef __LP64__
constexpr size_t ART_METHOD_ENTRY_OFFSET = 0x18;
#else
constexpr size_t ART_METHOD_ENTRY_OFFSET = 0x14;
#endif
constexpr uint32_t ACC_NATIVE = 0x0100;

using GetResourceStringArray = jobjectArray (*)(JNIEnv *, jclass, jlong, jint);

void *g_original_entry = nullptr;
std::vector<std::string> g_certs;
bool g_verbose = false;

void vlog(const char *fmt, ...) {
    if (!g_verbose) return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    __android_log_print(ANDROID_LOG_INFO, "COPG-VD", "roots: %s", buf);
}

void *readPointer(uint8_t *base, size_t offset) {
    void *value = nullptr;
    memcpy(&value, base + offset, sizeof(value));
    return value;
}

struct Mapping {
    std::string path;
    bool executable = false;
    bool found = false;
};

Mapping mappingOf(uintptr_t address) {
    Mapping out;
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return out;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char *save = nullptr;
        char *range = strtok_r(line, " \t\r\n", &save);
        char *perms = strtok_r(nullptr, " \t\r\n", &save);
        strtok_r(nullptr, " \t\r\n", &save);  // offset
        strtok_r(nullptr, " \t\r\n", &save);  // dev
        strtok_r(nullptr, " \t\r\n", &save);  // inode
        char *path = strtok_r(nullptr, " \t\r\n", &save);
        if (!range || !perms) continue;
        char *dash = strchr(range, '-');
        if (!dash) continue;
        *dash = '\0';
        char *end = nullptr;
        const unsigned long long start = strtoull(range, &end, 16);
        if (end == range) continue;
        const unsigned long long stop = strtoull(dash + 1, nullptr, 16);
        if (address < start || address >= stop) continue;
        out.found = true;
        out.executable = strchr(perms, 'x') != nullptr;
        out.path = path ? path : "";
        break;
    }
    fclose(f);
    return out;
}

jobjectArray appendCerts(JNIEnv *env, jobjectArray base) {
    if (!base) return nullptr;
    const jsize baseLen = env->GetArrayLength(base);
    if (env->ExceptionCheck()) return nullptr;
    jclass stringClass = env->FindClass("java/lang/String");
    if (!stringClass) return nullptr;
    jobjectArray out = env->NewObjectArray(
        baseLen + static_cast<jsize>(g_certs.size()), stringClass, nullptr);
    if (!out) {
        env->DeleteLocalRef(stringClass);
        return nullptr;
    }
    for (jsize i = 0; i < baseLen; i++) {
        jobject item = env->GetObjectArrayElement(base, i);
        if (!item) {
            env->DeleteLocalRef(out);
            env->DeleteLocalRef(stringClass);
            return nullptr;
        }
        env->SetObjectArrayElement(out, i, item);
        env->DeleteLocalRef(item);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(out);
            env->DeleteLocalRef(stringClass);
            return nullptr;
        }
    }
    for (size_t i = 0; i < g_certs.size(); i++) {
        jstring item = env->NewStringUTF(g_certs[i].c_str());
        if (!item) {
            env->DeleteLocalRef(out);
            env->DeleteLocalRef(stringClass);
            return nullptr;
        }
        env->SetObjectArrayElement(out, baseLen + static_cast<jsize>(i), item);
        env->DeleteLocalRef(item);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(out);
            env->DeleteLocalRef(stringClass);
            return nullptr;
        }
    }
    env->DeleteLocalRef(stringClass);
    return out;
}

jobjectArray hookedGetResourceStringArray(JNIEnv *env, jclass cls, jlong manager, jint resId) {
    auto original = reinterpret_cast<GetResourceStringArray>(
        __atomic_load_n(&g_original_entry, __ATOMIC_ACQUIRE));
    if (!original) return nullptr;
    jobjectArray base = original(env, cls, manager, resId);
    if (resId != VENDOR_ROOTS_ARRAY || g_certs.empty()) return base;
    jobjectArray out = appendCerts(env, base);
    if (!out) {
        // Never leave a pending exception for the framework.
        if (env->ExceptionCheck()) env->ExceptionClear();
        return base;
    }
    return out;
}

}  // namespace

bool install(JNIEnv *env, const std::vector<std::string> &certs, bool verbose) {
    g_verbose = verbose;
    if (!env || certs.empty() || g_original_entry) {
        vlog("skip env=%p certs=%zu hooked=%p", env, certs.size(), g_original_entry);
        return false;
    }
    jclass cls = env->FindClass(ASSET_MANAGER_CLASS);
    if (!cls) {
        vlog("FindClass failed");
        env->ExceptionClear();
        return false;
    }
    jmethodID method = env->GetStaticMethodID(cls, METHOD_NAME, METHOD_SIGNATURE);
    if (!method) {
        vlog("GetStaticMethodID failed");
        env->ExceptionClear();
        env->DeleteLocalRef(cls);
        return false;
    }
    env->DeleteLocalRef(cls);

    auto *art = reinterpret_cast<uint8_t *>(method);
    uint32_t flags = 0;
    memcpy(&flags, art + ART_METHOD_ACCESS_FLAGS_OFFSET, sizeof(flags));
    if ((flags & ACC_NATIVE) == 0) {
        vlog("not native flags=%#x", flags);
        return false;
    }

    void *original = readPointer(art, ART_METHOD_DATA_OFFSET);
    void *trampoline = readPointer(art, ART_METHOD_ENTRY_OFFSET);
    if (!original || !trampoline) {
        vlog("empty entry data=%p quick=%p", original, trampoline);
        return false;
    }

    const Mapping originalMap = mappingOf(reinterpret_cast<uintptr_t>(original));
    const Mapping trampolineMap = mappingOf(reinterpret_cast<uintptr_t>(trampoline));
    if (!originalMap.found || !originalMap.executable || originalMap.path.empty()) {
        vlog("bad original mapping found=%d exec=%d path=%s", originalMap.found,
             originalMap.executable, originalMap.path.c_str());
        return false;
    }
    if (originalMap.path == trampolineMap.path) {
        vlog("same module %s", originalMap.path.c_str());
        return false;
    }

    const uintptr_t field = reinterpret_cast<uintptr_t>(art + ART_METHOD_DATA_OFFSET);
    const long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return false;
    const uintptr_t start = field & ~static_cast<uintptr_t>(page - 1);
    const uintptr_t end = (field + sizeof(void *) + static_cast<uintptr_t>(page) - 1) &
                          ~static_cast<uintptr_t>(page - 1);
    if (mprotect(reinterpret_cast<void *>(start), end - start, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        vlog("mprotect failed errno=%d", errno);
        return false;
    }
    g_certs = certs;
    g_original_entry = original;
    void *hook = reinterpret_cast<void *>(&hookedGetResourceStringArray);
    *reinterpret_cast<void *volatile *>(field) = hook;
    vlog("hooked certs=%zu orig=%s quick=%s", certs.size(), originalMap.path.c_str(),
         trampolineMap.path.c_str());
    return true;
}

}  // namespace ommega_roots
