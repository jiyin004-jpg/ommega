/*
 * ======================================================================
 *  COPG-VD  ::  global device spoofer
 *  Spoof your device fingerprint and build: Zygisk, KernelSU/APatch/Magisk.
 *
 *  Copyright (C) 2026  VD171
 *  SPDX-License-Identifier: AGPL-3.0-or-later
 *  Fork by VD171.
 *
 *  Free software under the GNU AGPL v3 or later. NETWORK COPYLEFT: run a
 *  modified version, even as a service, and you MUST offer its source.
 *
 *  Site           : https://vd171.ru
 *  Site           : https://vd.priv8.ru
 *  Source         : https://github.com/VD171/COPG-VD
 *  GitHub         : @VD171 https://github.com/VD171
 *  XDA-Developers : @VD171 https://xdaforums.com/m/vd171.4699873/
 *  XDA thread     : https://xdaforums.com/t/COPG-VD.4807698/
 *  Telegram       : @VD_Priv8 https://t.me/VD_Priv8
 *  Channel        : @Priv8_VD https://t.me/Priv8_VD
 *  Discord        : @VD.Priv8 https://discord.com/users/1296831918989639721
 *  E-mail         : vd.priv8@pm.me
 * ======================================================================
 */
#include "prop_virtualizer.hpp"

#include <sys/mman.h>
#include <sys/system_properties.h>
#include <fcntl.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace copgvd::propvirt {
namespace {

constexpr size_t kValueMax = 92;

struct Region {
    uintptr_t start = 0, end = 0;
    int prot = 0;
    uint64_t offset = 0;
    std::string path;
    bool remapped = false;
};

struct Override {
    bool matched = false;
    std::string value;
};

Override overrideFor(const char* raw, const std::map<std::string, std::string>& v) {
    const std::string name(raw);
    auto get = [&](const char* k) -> std::string {
        auto it = v.find(k);
        return it == v.end() ? std::string() : it->second;
    };
    auto mapped = [&](const char* k) -> Override {
        return {true, get(k)};
    };
    auto ends = [&](const char* s) {
        const size_t n = strlen(s);
        return name.size() >= n && name.compare(name.size() - n, n, s) == 0;
    };
    if (ends(".build.fingerprint"))        return mapped("FINGERPRINT");
    if (ends(".build.id") || name == "ro.build.id") return mapped("ID");
    if (ends(".security_patch"))           return mapped("SECURITY_PATCH");
    if (name == "ro.product.first_api_level") return mapped("FIRST_API_LEVEL");
    if (ends(".brand"))                    return mapped("BRAND");
    if (ends(".model"))                    return mapped("MODEL");
    if (ends(".device"))                   return mapped("DEVICE");
    if (ends(".product.name") || ends(".build.product")) return mapped("PRODUCT");
    if (ends(".manufacturer"))             return mapped("MANUFACTURER");
    if (ends(".build.version.release"))    return mapped("ANDROID_VERSION");
    if (ends(".build.version.incremental")) return mapped("INCREMENTAL");
    if (name == "ro.hardware" || name == "ro.boot.hardware") return mapped("HARDWARE");
    return {};
}

bool isTrustStateProperty(const std::string& name) {
    static const char* const names[] = {
        "ro.boot.verifiedbootstate",
        "ro.boot.flash.locked",
        "ro.boot.vbmeta.device_state",
        "ro.boot.veritymode",
        "ro.boot.veritymode.managed",
    };
    for (const char* n : names) {
        if (name == n) return true;
    }
    return false;
}

bool isIdentityProperty(const std::string& name) {
    if (isTrustStateProperty(name)) return false;
    if (name == "ro.serialno" || name == "ro.hardware" || name == "ro.board.platform")
        return true;
    static const char* const prefixes[] = {
        "ro.boot.", "ro.soc.", "ro.product.", "ro.build."
    };
    for (const char* prefix : prefixes) {
        if (name.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

struct Target { const prop_info* pi; std::string value; };
struct Ctx {
    const std::map<std::string, std::string>* values;
    const std::map<std::string, std::string>* build_prop;
    std::vector<Target>* targets;
};
struct Inner { Ctx* ctx; const prop_info* pi; };

}  // namespace

bool install(const std::map<std::string, std::string>& values,
             const std::map<std::string, std::string>* build_prop) {
    std::vector<Target> targets;
    Ctx ctx{&values, build_prop, &targets};
    __system_property_foreach([](const prop_info* pi, void* c) {
        Inner inner{static_cast<Ctx*>(c), pi};
        __system_property_read_callback(pi, [](void* cc, const char* name, const char*, uint32_t) {
            Inner* in = static_cast<Inner*>(cc);
            const std::string prop_name(name);
            if (in->ctx->build_prop) {
                auto it = in->ctx->build_prop->find(prop_name);
                if (it != in->ctx->build_prop->end()) {
                    if (it->second.size() < kValueMax) {
                        in->ctx->targets->push_back({in->pi, it->second});
                    } else if (isIdentityProperty(prop_name)) {
                        in->ctx->targets->push_back({in->pi, std::string()});
                    }
                    return;
                }
            }
            Override ov = overrideFor(name, *in->ctx->values);
            if (ov.matched && !ov.value.empty() && ov.value.size() < kValueMax) {
                in->ctx->targets->push_back({in->pi, std::move(ov.value)});
            } else if (isIdentityProperty(prop_name)) {
                in->ctx->targets->push_back({in->pi, std::string()});
            }
        }, &inner);
    }, &ctx);
    if (targets.empty()) return false;

    std::vector<Region> regions;
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        uintptr_t s = 0, e = 0;
        char perms[5] = {}, dev[16] = {}, path[256] = {};
        unsigned long off = 0, ino = 0;
        if (sscanf(line, "%zx-%zx %4s %lx %15s %lu %255[^\n]", &s, &e, perms, &off, dev, &ino, path) >= 7) {
            std::string p(path);
            const size_t q = p.find_first_not_of(' ');
            p = (q == std::string::npos) ? std::string() : p.substr(q);
            if (p.rfind("/dev/__properties__/", 0) == 0) {
                int prot = 0;
                if (perms[0] == 'r') prot |= PROT_READ;
                if (perms[1] == 'w') prot |= PROT_WRITE;
                if (perms[2] == 'x') prot |= PROT_EXEC;
                regions.push_back({s, e, prot, off, std::move(p), false});
            }
        }
    }
    fclose(f);
    if (regions.empty()) return false;

    for (auto& t : targets) {
        const uintptr_t a = reinterpret_cast<uintptr_t>(t.pi);
        Region* r = nullptr;
        for (auto& rg : regions)
            if (a >= rg.start && a <= rg.end - sizeof(uint32_t) - kValueMax) { r = &rg; break; }
        if (!r) continue;
        if (!r->remapped) {
            const int fd = open(r->path.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0) continue;
            void* m = mmap(reinterpret_cast<void*>(r->start), r->end - r->start,
                           PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, r->offset);
            close(fd);
            if (m == MAP_FAILED) continue;
            r->remapped = true;
        } else if (mprotect(reinterpret_cast<void*>(r->start), r->end - r->start,
                            PROT_READ | PROT_WRITE) != 0) {
            continue;
        }
        auto* serial = reinterpret_cast<uint32_t*>(a);
        const uint32_t oldSerial = __atomic_load_n(serial, __ATOMIC_ACQUIRE);
        __atomic_store_n(serial, oldSerial | 1U, __ATOMIC_RELEASE);
        char* value = reinterpret_cast<char*>(a) + sizeof(uint32_t);
        memset(value, 0, kValueMax);
        memcpy(value, t.value.c_str(), t.value.size());
        const uint32_t newSerial = (static_cast<uint32_t>(t.value.size()) << 24) |
                                   ((oldSerial + 2U) & 0x00fefffeU);
        __atomic_store_n(serial, newSerial, __ATOMIC_RELEASE);
    }

    for (auto& rg : regions)
        if (rg.remapped)
            mprotect(reinterpret_cast<void*>(rg.start), rg.end - rg.start, rg.prot);
    return true;
}

}  // namespace copgvd::propvirt
