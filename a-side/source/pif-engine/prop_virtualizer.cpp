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

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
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

static bool inBuildOrProductNamespace(const std::string& name) {
    static const char* const prefixes[] = {
        "ro.product.", "ro.build.", "ro.vendor.build.", "ro.odm.build.",
        "ro.system.build.", "ro.system_ext.build.",
    };
    for (const char* prefix : prefixes) {
        if (name.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

Override overrideFor(const char* raw, const std::map<std::string, std::string>& v) {
    const std::string name(raw);
    auto mapped = [&](const char* k) -> Override {
        auto it = v.find(k);
        if (it == v.end() || it->second.empty()) return {};
        return {true, it->second};
    };
    auto ends = [&](const char* s) {
        const size_t n = strlen(s);
        return name.size() >= n && name.compare(name.size() - n, n, s) == 0;
    };
    if (ends(".security_patch")) return mapped("SECURITY_PATCH");
    if (name == "ro.hardware" || name == "ro.boot.hardware") return mapped("HARDWARE");
    if (!inBuildOrProductNamespace(name)) return {};
    if (ends(".build.fingerprint")) return mapped("FINGERPRINT");
    if (ends(".build.id") || name == "ro.build.id") return mapped("ID");
    if (name == "ro.product.first_api_level") return mapped("FIRST_API_LEVEL");
    if (ends(".brand")) return mapped("BRAND");
    if (ends(".model")) return mapped("MODEL");
    if (ends(".device")) return mapped("DEVICE");
    if (ends(".product.name") || ends(".build.product")) return mapped("PRODUCT");
    if (ends(".manufacturer")) return mapped("MANUFACTURER");
    if (ends(".build.version.release")) return mapped("ANDROID_VERSION");
    if (ends(".build.version.incremental")) return mapped("INCREMENTAL");
    return {};
}

struct Target {
    const prop_info* pi;
    std::string value;
};

static bool isTrustStateProperty(const std::string& name) {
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

static bool isIdentityProperty(const std::string& name) {
    if (isTrustStateProperty(name)) return false;
    if (name == "ro.serialno" || name == "ro.hardware" || name == "ro.board.platform") return true;
    static const char* const prefixes[] = {
        "ro.boot.", "ro.soc.", "ro.product.", "ro.build.",
    };
    for (const char* prefix : prefixes) {
        if (name.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

static bool shouldInjectProp(const std::string& name) {
    if (name.rfind("ro.build.", 0) == 0 || name.rfind("ro.product.", 0) == 0 ||
        name.rfind("ro.vendor.build.", 0) == 0 || name.rfind("ro.odm.build.", 0) == 0 ||
        name.rfind("ro.system.build.", 0) == 0 ||
        name.rfind("ro.system_ext.build.", 0) == 0 ||
        name.rfind("ro.boot.", 0) == 0 || name.rfind("ro.soc.", 0) == 0 ||
        name.rfind("ro.board.", 0) == 0 || name.rfind("ro.secure", 0) == 0) {
        return true;
    }
    return name == "ro.hardware" || name == "ro.boot.hardware" ||
           name == "ro.debuggable" || name == "ro.adb.secure";
}

static bool validKeyStart(unsigned char c) {
    return std::isalpha(c) || c == '_';
}

static bool validKeyChar(unsigned char c) {
    return std::isalnum(c) || c == '_' || c == '.' || c == '-' || c == '@';
}

// 直接读属性文件取当前值，避免 __system_property_foreach 把进程里所有属性区都映射出来。
static void scanPropertyArea(const std::vector<unsigned char>& buf,
                             const std::set<std::string>& wanted,
                             bool collect_identity,
                             std::map<std::string, std::string>& out) {
    const size_t n = buf.size();
    size_t p = 0;
    while (p < n) {
        if (buf[p] != 'r' || !validKeyStart(buf[p])) {
            p++;
            continue;
        }
        size_t q = p;
        while (q < n && q - p <= 92 && validKeyChar(buf[q])) q++;
        if (q < n && buf[q] == 0 && q - p >= 2) {
            std::string name(reinterpret_cast<const char*>(buf.data() + p), q - p);
            const bool taken = wanted.find(name) != wanted.end() ||
                               (collect_identity && isIdentityProperty(name));
            if (taken && p >= 93) {
                const size_t len = buf[p - 93];
                if (len <= 91) {
                    const size_t vstart = p - 92;
                    if (vstart + len <= p) {
                        bool zeroed = true;
                        for (size_t z = vstart + len; z < p; ++z) {
                            if (buf[z] != 0) {
                                zeroed = false;
                                break;
                            }
                        }
                        bool printable = zeroed;
                        for (size_t z = 0; printable && z < len; ++z) {
                            const unsigned char c = buf[vstart + z];
                            if (c < 0x20 || c >= 0x7f) printable = false;
                        }
                        if (printable) {
                            out[name] = std::string(
                                reinterpret_cast<const char*>(buf.data() + vstart), len);
                        }
                    }
                }
            }
            p = q + 1;
        } else {
            p++;
        }
    }
}

static bool readWholeFile(const char* path, std::vector<unsigned char>& out) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st {};
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > 4 * 1024 * 1024) {
        close(fd);
        return false;
    }
    out.resize(static_cast<size_t>(st.st_size));
    size_t got = 0;
    while (got < out.size()) {
        const ssize_t n = read(fd, out.data() + got, out.size() - got);
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    close(fd);
    out.resize(got);
    return got > 0;
}

// /dev/__properties__ 目录对 app 没有读权限（0711），不能 readdir。
// 从 property_contexts 解析属性名前缀到属性上下文，按需只读相关上下文文件。
struct PropertyContextRule {
    std::string prefix;
    std::string context;
    bool exact = false;
};

static void collectPropertyContextRules(std::vector<PropertyContextRule>& rules) {
    rules.clear();
    static const char* const context_files[] = {
        "/system/etc/selinux/plat_property_contexts",
        "/system_ext/etc/selinux/system_ext_property_contexts",
        "/product/etc/selinux/product_property_contexts",
        "/vendor/etc/selinux/vendor_property_contexts",
        "/odm/etc/selinux/odm_property_contexts",
    };
    std::vector<unsigned char> text;
    for (const char* file : context_files) {
        if (!readWholeFile(file, text)) continue;
        const std::string content(text.begin(), text.end());
        size_t pos = 0;
        while (pos < content.size()) {
            size_t end = content.find('\n', pos);
            if (end == std::string::npos) end = content.size();
            const size_t line_start = pos;
            pos = end + 1;
            std::string line = content.substr(line_start, end - line_start);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
                line.pop_back();
            }
            size_t s = 0;
            while (s < line.size() && (line[s] == ' ' || line[s] == '\t')) s++;
            if (s >= line.size() || line[s] == '#') continue;
            size_t e = s;
            while (e < line.size() && line[e] != ' ' && line[e] != '\t') e++;
            const std::string prefix = line.substr(s, e - s);
            s = e;
            while (s < line.size() && (line[s] == ' ' || line[s] == '\t')) s++;
            e = s;
            while (e < line.size() && line[e] != ' ' && line[e] != '\t') e++;
            if (e - s < 4) continue;
            const std::string ctx = line.substr(s, e - s);
            if (ctx.rfind("u:object_r:", 0) != 0) continue;
            if (ctx.size() < 3 || ctx.compare(ctx.size() - 3, 3, ":s0") != 0) continue;
            s = e;
            while (s < line.size() && (line[s] == ' ' || line[s] == '\t')) s++;
            const bool exact = line.compare(s, 5, "exact") == 0;
            rules.push_back({prefix, ctx, exact});
        }
    }
}

static std::string resolvePropertyContext(const std::string& name,
                                         const std::vector<PropertyContextRule>& rules) {
    const std::string* best = nullptr;
    size_t best_len = 0;
    for (const auto& rule : rules) {
        bool match = rule.exact ? name == rule.prefix
                                : name.rfind(rule.prefix, 0) == 0;
        if (!match) continue;
        if (rule.prefix.size() >= best_len) {
            best_len = rule.prefix.size();
            best = &rule.context;
        }
    }
    return best ? *best : std::string();
}

static bool contextMayHoldIdentity(const std::string& ctx,
                                   const std::vector<PropertyContextRule>& rules) {
    static const char* const identity_prefixes[] = {
        "ro.boot.", "ro.soc.", "ro.product.", "ro.build.",
        "ro.serialno", "ro.hardware", "ro.board.platform",
    };
    for (const auto& rule : rules) {
        if (rule.context != ctx) continue;
        for (const char* idp : identity_prefixes) {
            const std::string id(idp);
            if (rule.prefix.rfind(id, 0) == 0 || id.rfind(rule.prefix, 0) == 0) return true;
        }
    }
    return false;
}

// 没有 property_contexts 可读时的兜底：从已映射路径和 context 文件里收集全部属性区。
static void collectAreaPathsFallback(std::set<std::string>& paths) {
    if (FILE* f = fopen("/proc/self/maps", "r")) {
        char line[1024];
        while (fgets(line, sizeof(line), f)) {
            const char* p = strstr(line, "/dev/__properties__/");
            if (!p) continue;
            std::string path(p);
            while (!path.empty() && (path.back() == '\n' || path.back() == ' ' ||
                                     path.back() == '\r' || path.back() == '\t')) {
                path.pop_back();
            }
            if (!path.empty()) paths.insert(path);
        }
        fclose(f);
    }
    std::vector<unsigned char> text;
    for (const char* file : {
             "/system/etc/selinux/plat_property_contexts",
             "/system_ext/etc/selinux/system_ext_property_contexts",
             "/product/etc/selinux/product_property_contexts",
             "/vendor/etc/selinux/vendor_property_contexts",
             "/odm/etc/selinux/odm_property_contexts",
         }) {
        if (!readWholeFile(file, text)) continue;
        const std::string content(text.begin(), text.end());
        size_t pos = 0;
        while (pos < content.size()) {
            size_t end = content.find('\n', pos);
            if (end == std::string::npos) end = content.size();
            const size_t line_start = pos;
            pos = end + 1;
            std::string line = content.substr(line_start, end - line_start);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
            size_t s = 0;
            while (s < line.size() && (line[s] == ' ' || line[s] == '\t')) s++;
            if (s >= line.size() || line[s] == '#') continue;
            size_t e = line.find_first_of(" \t", s);
            if (e == std::string::npos) e = line.size();
            s = e;
            while (s < line.size() && (line[s] == ' ' || line[s] == '\t')) s++;
            e = s;
            while (e < line.size() && line[e] != ' ' && line[e] != '\t') e++;
            if (e - s < 4) continue;
            const std::string ctx = line.substr(s, e - s);
            if (ctx.rfind("u:object_r:", 0) != 0) continue;
            if (ctx.size() < 3 || ctx.compare(ctx.size() - 3, 3, ":s0") != 0) continue;
            paths.insert("/dev/__properties__/" + ctx);
        }
    }
}

}  // namespace

bool install(const std::map<std::string, std::string>& values,
             const std::map<std::string, std::string>* build_prop) {
    if (!build_prop || build_prop->empty()) return false;

    std::set<std::string> wanted;
    for (const auto& kv : *build_prop) {
        if (shouldInjectProp(kv.first)) wanted.insert(kv.first);
    }
    static const char* const mapped_names[] = {
        "ro.build.fingerprint", "ro.build.id", "ro.build.version.release",
        "ro.build.version.incremental", "ro.product.model", "ro.product.brand",
        "ro.product.device", "ro.product.name", "ro.product.manufacturer",
        "ro.product.first_api_level", "ro.hardware", "ro.boot.hardware",
    };
    for (const char* name : mapped_names) wanted.insert(name);

    std::map<std::string, std::string> current;
    std::vector<unsigned char> buf;
    std::vector<PropertyContextRule> rules;
    collectPropertyContextRules(rules);
    if (!rules.empty()) {
        std::map<std::string, std::set<std::string>> by_context;
        for (const auto& name : wanted) {
            const std::string ctx = resolvePropertyContext(name, rules);
            if (!ctx.empty()) by_context[ctx].insert(name);
        }
        for (const auto& rule : rules) {
            if (contextMayHoldIdentity(rule.context, rules)) {
                by_context[rule.context];  // 确保身份属性所在上下文也被扫描
            }
        }
        for (const auto& kv : by_context) {
            const std::string path = "/dev/__properties__/" + kv.first;
            if (!readWholeFile(path.c_str(), buf)) continue;
            const bool collect_identity = contextMayHoldIdentity(kv.first, rules);
            scanPropertyArea(buf, kv.second, collect_identity, current);
        }
    } else {
        std::set<std::string> area_paths;
        collectAreaPathsFallback(area_paths);
        for (const auto& path : area_paths) {
            if (!readWholeFile(path.c_str(), buf)) continue;
            scanPropertyArea(buf, wanted, true, current);
        }
    }

    std::set<std::string> candidates = wanted;
    for (const auto& kv : current) {
        if (isIdentityProperty(kv.first)) candidates.insert(kv.first);
    }

    std::vector<Target> targets;
    for (const auto& name : candidates) {
        const bool identity = isIdentityProperty(name);
        std::string desired;
        bool has_desired = false;
        auto bit = build_prop->find(name);
        if (bit != build_prop->end() && shouldInjectProp(name)) {
            desired = bit->second;
            has_desired = true;
        } else {
            Override ov = overrideFor(name.c_str(), values);
            if (ov.matched && !ov.value.empty()) {
                desired = std::move(ov.value);
                has_desired = true;
            } else if (identity && !isTrustStateProperty(name)) {
                desired.clear();
                has_desired = true;
            }
        }
        if (!has_desired) continue;
        auto cit = current.find(name);
        if (cit == current.end()) continue;
        if (cit->second == desired) continue;
        // 原生为空、模板有默认值的非身份属性不主动补写，避免和运行时状态分叉。
        if (!identity && cit->second.empty() && !desired.empty()) continue;
        if (desired.size() >= kValueMax) continue;
        const prop_info* pi = __system_property_find(name.c_str());
        if (!pi) continue;
        targets.push_back({pi, std::move(desired)});
    }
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
