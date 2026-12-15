/*
 * ======================================================================
 *  COPG-VD  ::  global device spoofer
 *  Spoof your device fingerprint and build: Zygisk, KernelSU/APatch/Magisk.
 *
 *  Copyright (C) 2026  AlirezaParsi & VD171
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
#include <jni.h>
#include <string>
#include <zygisk.hpp>
#include <map>
#include <set>
#include <vector>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/system_properties.h>
#include <arpa/inet.h>
#include <cstdlib>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <android/log.h>
#include <algorithm>
#include <cctype>
#include "prop_virtualizer.hpp"
#include "attest_roots.hpp"

#define JSMN_STATIC
#define JSMN_STRICT
#include "jsmn.h"

#define LOG_TAG "COPG-VD"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define ERROR_LOG(...) LOGE("[ERROR] " __VA_ARGS__)
static bool g_verbose = false;
#define LOGV(...) do { if (g_verbose) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__); } while (0)

static const std::string profile_file = "/data/misc/keystore/ommega/data/pif_engine.json";
static const std::string build_prop_file = "/data/misc/keystore/ommega/data/pif_build.prop";
static const std::string zygisk_conf_path = "/data/adb/modules/ommega/zygisk.conf";
static const std::string served_chain_path = "/data/misc/keystore/ommega/data/served_chain.pem";
static const std::string keybox_dir = "/data/misc/keystore/ommega";
static const char* const keybox_files[] = {"keybox_tee.xml", "keybox_strongbox.xml"};
static const std::string rom_prop_file = "/system/build.prop";
static constexpr size_t MAX_PROFILE_BYTES = 4096;
static constexpr size_t MAX_CERTS_BYTES = 32 * 1024;
static constexpr size_t MAX_BUILD_PROP_BYTES = 64 * 1024;
static constexpr size_t MAX_COMPANION_BYTES = 64 * 1024;
static constexpr unsigned char OP_PROFILE = 1;
static constexpr unsigned char OP_CERTS = 2;
static constexpr unsigned char OP_FLAGS = 3;
static constexpr unsigned char OP_BUILD_PROP = 4;
static const std::string cert_begin = "-----BEGIN CERTIFICATE-----";
static const std::string cert_end = "-----END CERTIFICATE-----";

enum class VersionPolicy { Never, Rom, Force };

struct RomVersion {
    std::string release;
    std::string codename;
    int sdk = 0;
};

struct DeviceInfo {
    std::string brand;
    std::string device;
    std::string manufacturer;
    std::string model;
    std::string fingerprint;
    std::string product;
    std::string android_version;
    int version_sdk_int = 0;
    std::string board;
    std::string bootloader;
    std::string hardware;
    std::string id;
    std::string display;
    std::string host;
    std::string odm_sku;
    std::string sku;
    std::string user;
    int64_t time = 0;
    std::string version_incremental;
    std::string version_sdk;
    int version_sdk_int_full = 0;
    std::string version_security_patch;
    std::string version_release_or_codename;
    std::string version_release_or_preview_display;
    std::string version_codename;
    int version_device_initial_sdk_int = 0;
};

struct ScopeConfig {
    std::string mode = "playstore";
    bool motor_jni = true;
    bool motor_prop_hook = true;
    bool motor_drm = false;
    std::string prop_method = "off";
    std::vector<std::string> whitelist;
    std::vector<std::string> blacklist;
    std::vector<std::string> playstore;
    std::vector<std::string> global_fields;
    std::vector<std::string> drm_targets;
    std::map<std::string, std::map<std::string, std::string>> process_overrides;
    bool verbose_logs = false;
};

static inline std::string trim(const std::string& str) {
    auto start = std::find_if_not(str.begin(), str.end(), [](unsigned char c) { 
        return std::isspace(c); 
    });
    auto end = std::find_if_not(str.rbegin(), str.rend(), [](unsigned char c) { 
        return std::isspace(c); 
    }).base();
    return (start < end) ? std::string(start, end) : std::string();
}

static bool readFile(const std::string& path, std::string& out) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    out.clear();
    char buf[4096];
    for (;;) {
        const ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) { close(fd); return false; }
        if (n == 0) break;
        out.append(buf, static_cast<size_t>(n));
        if (out.size() > (1u << 20)) break;
    }
    close(fd);
    return true;
}

static bool readExact(int fd, void* buf, size_t len) {
    auto* p = static_cast<char*>(buf);
    size_t done = 0;
    while (done < len) {
        const ssize_t n = recv(fd, p + done, len - done, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

static bool publishFrame(int fd, const std::string& payload) {
    const uint32_t len = htonl(static_cast<uint32_t>(payload.size()));
    std::string frame(reinterpret_cast<const char*>(&len), 4);
    frame.append(payload);
    size_t sent = 0;
    while (sent < frame.size()) {
        const ssize_t n = send(fd, frame.data() + sent, frame.size() - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

static bool requestCompanion(zygisk::Api* api, unsigned char op, std::string& out) {
    out.clear();
    if (!api) return false;
    const int fd = api->connectCompanion();
    if (fd < 0) return false;
    const struct timeval tv{2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    bool ok = false;
    do {
        if (send(fd, &op, 1, MSG_NOSIGNAL) != 1) break;
        uint32_t lenNet = 0;
        if (!readExact(fd, &lenNet, sizeof(lenNet))) break;
        const uint32_t len = ntohl(lenNet);
        if (len > MAX_COMPANION_BYTES) break;
        out.resize(len);
        if (len > 0 && !readExact(fd, out.data(), len)) {
            out.clear();
            break;
        }
        ok = true;
    } while (false);
    close(fd);
    return ok;
}

static void extractCertificates(const std::string& xml, std::vector<std::string>& certs) {
    size_t pos = 0;
    while (true) {
        const size_t begin = xml.find(cert_begin, pos);
        if (begin == std::string::npos) break;
        const size_t bodyStart = begin + cert_begin.size();
        const size_t end = xml.find(cert_end, bodyStart);
        if (end == std::string::npos) break;
        std::string body;
        for (size_t i = bodyStart; i < end; i++) {
            const unsigned char c = static_cast<unsigned char>(xml[i]);
            if (!std::isspace(c)) body.push_back(static_cast<char>(c));
        }
        if (!body.empty()) certs.push_back(cert_begin + " " + body + " " + cert_end);
        pos = end + cert_end.size();
    }
}

static std::string loadCertsPayload() {
    std::string text;
    if (readFile(served_chain_path, text)) {
        std::string payload;
        size_t start = 0;
        while (start < text.size()) {
            size_t nl = text.find('\n', start);
            if (nl == std::string::npos) nl = text.size();
            std::string line = text.substr(start, nl - start);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
            if (line.rfind(cert_begin, 0) == 0 && line.size() > cert_begin.size() + cert_end.size() &&
                line.compare(line.size() - cert_end.size(), cert_end.size(), cert_end) == 0) {
                payload += line;
                payload.push_back('\n');
            }
            start = nl + 1;
        }
        if (!payload.empty() && payload.size() <= MAX_CERTS_BYTES) return payload;
    }
    std::vector<std::string> certs;
    for (const char* name : keybox_files) {
        std::string xml;
        if (!readFile(keybox_dir + "/" + name, xml)) continue;
        std::vector<std::string> found;
        extractCertificates(xml, found);
        for (size_t i = 1; i < found.size(); i++) {
            if (std::find(certs.begin(), certs.end(), found[i]) == certs.end())
                certs.push_back(found[i]);
        }
    }
    std::string payload;
    for (size_t i = 0; i < certs.size(); i++) {
        if (i > 0) payload.push_back('\n');
        payload += certs[i];
    }
    if (payload.size() > MAX_CERTS_BYTES) return std::string();
    return payload;
}

static void companionHandler(int client) {
    const struct timeval tv{2, 0};
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    unsigned char op = 0;
    if (readExact(client, &op, 1) == false) return;
    std::string payload;
    if (op == OP_PROFILE) {
        std::string text;
        if (readFile(profile_file, text) && text.size() <= MAX_PROFILE_BYTES) payload = text;
    } else if (op == OP_FLAGS) {
        readFile(zygisk_conf_path, payload);
    } else if (op == OP_CERTS) {
        payload = loadCertsPayload();
    } else if (op == OP_BUILD_PROP) {
        std::string text;
        if (readFile(build_prop_file, text) && text.size() <= MAX_BUILD_PROP_BYTES)
            payload = text;
    } else {
        return;
    }
    if (payload.size() > MAX_COMPANION_BYTES) payload.clear();
    publishFrame(client, payload);
}

static bool parseInt(const std::string& s, long long& out) {
    if (s.empty()) return false;
    char* end = nullptr;
    errno = 0;
    const long long v = strtoll(s.c_str(), &end, 10);
    if (errno != 0 || end == s.c_str() || *end != '\0') return false;
    out = v;
    return true;
}

static void forEachLine(const std::string& text, void (*fn)(const std::string&, void*), void* ctx) {
    size_t start = 0;
    while (start < text.size()) {
        size_t nl = text.find('\n', start);
        if (nl == std::string::npos) nl = text.size();
        fn(text.substr(start, nl - start), ctx);
        start = nl + 1;
    }
}

static RomVersion readRomVersion() {
    RomVersion rom;
    std::string text;
    if (!readFile(rom_prop_file, text)) return rom;
    forEachLine(text, [](const std::string& line, void* ctx) {
        RomVersion& r = *static_cast<RomVersion*>(ctx);
        auto take = [&line](const char* key, std::string& out) {
            const std::string needle = std::string(key) + "=";
            if (line.rfind(needle, 0) == 0) out = trim(line.substr(needle.size()));
        };
        take("ro.build.version.release", r.release);
        take("ro.build.version.codename", r.codename);
        std::string sdk;
        take("ro.build.version.sdk", sdk);
        long long v;
        if (!sdk.empty() && parseInt(sdk, v)) r.sdk = static_cast<int>(v);
    }, &rom);
    return rom;
}

static VersionPolicy readVersionPolicy(const std::string& text) {
    size_t p = text.find("\"spoof_version\"");
    if (p != std::string::npos && (p = text.find(':', p)) != std::string::npos) {
        const size_t q = text.find('"', p);
        if (q != std::string::npos) {
            const size_t e = text.find('"', q + 1);
            if (e != std::string::npos) {
                const std::string value = text.substr(q + 1, e - q - 1);
                if (value == "force") return VersionPolicy::Force;
                if (value == "rom") return VersionPolicy::Rom;
            }
        }
    }
    return VersionPolicy::Never;
}

static void parseBuildProp(const std::string& text, std::map<std::string, std::string>& out) {
    out.clear();
    size_t start = 0;
    while (start < text.size()) {
        size_t nl = text.find('\n', start);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(start, nl - start);
        start = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        const std::string key = trim(line.substr(0, eq));
        if (key.empty() || key.find_first_of(" \t=") != std::string::npos) continue;
        out[key] = line.substr(eq + 1);
    }
}

static std::string releaseOrCodename(const std::string& codename, const std::string& release) {
    return (codename.empty() || codename == "REL") ? release : codename;
}

using Config = std::map<std::string, std::string>;

static int skipToken(const std::vector<jsmntok_t>& t, int i) {
    int j = i + 1;
    for (int k = 0; k < t[i].size; k++) j = skipToken(t, j);
    return j;
}

static std::string tokenText(const std::string& text, const jsmntok_t& tok) {
    return text.substr(tok.start, tok.end - tok.start);
}

static bool trailingComma(const std::string& text, const jsmntok_t& tok) {
    int p = tok.end - 2;
    while (p > tok.start && std::isspace(static_cast<unsigned char>(text[p]))) p--;
    return p > tok.start && text[p] == ',';
}

static bool gapHas(const std::string& text, int a, int b, char c) {
    for (int p = a; p < b && p < static_cast<int>(text.size()); p++) if (text[p] == c) return true;
    return false;
}

// Bound the recursion depth: a maliciously deep (root-only) config must be REJECTED,
// not overflow the stack. Real configs nest 2-3 levels; 64 is far above any legit file.
// validTree() gates readConfig(), so capping it here also bounds skipToken() below (it
// only ever runs on a tree that already passed this check).
static constexpr int kMaxJsonDepth = 64;
static bool validTree(const std::string& text, const std::vector<jsmntok_t>& t, int i, int& next, int depth = 0) {
    if (depth > kMaxJsonDepth) return false;
    const jsmntok_t& tok = t[i];
    if ((tok.type == JSMN_OBJECT || tok.type == JSMN_ARRAY) && tok.size > 0 && trailingComma(text, tok))
        return false;
    if (tok.type == JSMN_OBJECT) {
        int j = i + 1, prevEnd = -1;
        for (int k = 0; k < tok.size; k++) {
            if (j + 1 >= static_cast<int>(t.size()) || t[j].type != JSMN_STRING || t[j].size != 1) return false;
            if (prevEnd >= 0 && !gapHas(text, prevEnd, t[j].start, ',')) return false;
            if (!gapHas(text, t[j].end, t[j + 1].start, ':')) return false;
            int after;
            if (!validTree(text, t, j + 1, after, depth + 1)) return false;
            prevEnd = t[j + 1].end;
            j = after;
        }
        next = j;
        return true;
    }
    if (tok.type == JSMN_ARRAY) {
        int j = i + 1, prevEnd = -1;
        for (int k = 0; k < tok.size; k++) {
            if (j >= static_cast<int>(t.size())) return false;
            if (prevEnd >= 0 && !gapHas(text, prevEnd, t[j].start, ',')) return false;
            int after;
            if (!validTree(text, t, j, after, depth + 1)) return false;
            prevEnd = t[j].end;
            j = after;
        }
        next = j;
        return true;
    }
    if (tok.size != 0) return false;
    next = i + 1;
    return true;
}

static bool parseConfigText(const std::string& text, Config& out, std::set<std::string>* del = nullptr,
                            ScopeConfig* scope = nullptr) {
    if (text.empty()) return false;

    jsmn_parser parser;
    jsmn_init(&parser);
    const int count = jsmn_parse(&parser, text.data(), text.size(), nullptr, 0);
    if (count <= 0) return false;
    std::vector<jsmntok_t> tokens(static_cast<size_t>(count));
    jsmn_init(&parser);
    if (jsmn_parse(&parser, text.data(), text.size(), tokens.data(), static_cast<unsigned>(count)) < 0)
        return false;
    if (tokens[0].type != JSMN_OBJECT) return false;
    int end = 0;
    if (!validTree(text, tokens, 0, end) || end != count) return false;

    int i = 1;
    for (int k = 0; k < tokens[0].size; k++) {
        const jsmntok_t& key = tokens[i];
        const jsmntok_t& val = tokens[i + 1];
        const std::string keyName = (key.type == JSMN_STRING) ? tokenText(text, key) : std::string();
        if (keyName == LOG_TAG && val.type == JSMN_OBJECT) {
            int p = i + 2;
            for (int n = 0; n < val.size; n++) {
                const jsmntok_t& k2 = tokens[p];
                const jsmntok_t& v2 = tokens[p + 1];
                if (k2.type == JSMN_STRING && (v2.type == JSMN_STRING || v2.type == JSMN_PRIMITIVE)) {
                    out[tokenText(text, k2)] = tokenText(text, v2);
                }
                p = skipToken(tokens, p);
            }
        } else if (del && keyName == "COPG-VD-Delete" && val.type == JSMN_ARRAY) {
            int p = i + 2;
            for (int n = 0; n < val.size; n++) {
                if (tokens[p].type == JSMN_STRING) del->insert(tokenText(text, tokens[p]));
                p = skipToken(tokens, p);
            }
        } else if (scope && keyName == "scope_mode" && val.type == JSMN_STRING) {
            scope->mode = tokenText(text, val);
        } else if (scope && keyName == "prop_method" && val.type == JSMN_STRING) {
            scope->prop_method = tokenText(text, val);
        } else if (scope && keyName == "motor_jni" && val.type == JSMN_PRIMITIVE) {
            scope->motor_jni = tokenText(text, val) != "false";
        } else if (scope && keyName == "motor_prop_hook" && val.type == JSMN_PRIMITIVE) {
            scope->motor_prop_hook = tokenText(text, val) != "false";
        } else if (scope && keyName == "motor_drm" && val.type == JSMN_PRIMITIVE) {
            scope->motor_drm = tokenText(text, val) == "true";
        } else if (scope && keyName == "verbose_logs" && val.type == JSMN_PRIMITIVE) {
            scope->verbose_logs = tokenText(text, val) == "true";
        } else if (scope && val.type == JSMN_ARRAY &&
                   (keyName == "scope_whitelist" || keyName == "scope_blacklist" ||
                    keyName == "scope_playstore_targets" || keyName == "global_fields" ||
                    keyName == "drm_targets")) {
            std::vector<std::string>& dst = keyName == "scope_whitelist" ? scope->whitelist
                                          : keyName == "scope_blacklist" ? scope->blacklist
                                          : keyName == "global_fields"   ? scope->global_fields
                                          : keyName == "drm_targets"     ? scope->drm_targets
                                                                         : scope->playstore;
            int p = i + 2;
            for (int n = 0; n < val.size; n++) {
                if (tokens[p].type == JSMN_STRING) dst.push_back(tokenText(text, tokens[p]));
                p = skipToken(tokens, p);
            }
        } else if (scope && keyName == "process_overrides" && val.type == JSMN_OBJECT) {
            int p = i + 2;
            for (int n = 0; n < val.size; n++) {
                const jsmntok_t& procKey = tokens[p];
                const jsmntok_t& procVal = tokens[p + 1];
                if (procKey.type == JSMN_STRING && procVal.type == JSMN_OBJECT) {
                    std::map<std::string, std::string> fields;
                    int q = p + 2;
                    for (int m = 0; m < procVal.size; m++) {
                        const jsmntok_t& fk = tokens[q];
                        const jsmntok_t& fv = tokens[q + 1];
                        if (fk.type == JSMN_STRING && (fv.type == JSMN_STRING || fv.type == JSMN_PRIMITIVE))
                            fields[tokenText(text, fk)] = tokenText(text, fv);
                        q = skipToken(tokens, q);
                    }
                    scope->process_overrides[tokenText(text, procKey)] = fields;
                }
                p = skipToken(tokens, p);
            }
        }
        i = skipToken(tokens, i);
    }
    return true;
}

static std::string get(const Config& c, const char* key, const std::string& fallback = "") {
    auto it = c.find(key);
    return it == c.end() ? fallback : it->second;
}

static bool procMatches(const std::string& entry, const std::string& proc) {
    return proc == entry || proc.rfind(entry + ":", 0) == 0;
}
static bool inScope(const ScopeConfig& sc, const std::string& proc) {
    if (sc.mode == "whitelist") {
        for (const auto& e : sc.whitelist) if (procMatches(e, proc)) return true;
        return false;
    }
    if (sc.mode == "blacklist") {
        for (const auto& e : sc.blacklist) if (procMatches(e, proc)) return false;
        return true;
    }
    if (sc.mode == "playstore") {
        if (sc.playstore.empty())
            return proc == "com.google.android.gms" ||
                   proc == "com.google.android.gms.unstable" ||
                   proc == "com.google.android.gms.persistent" ||
                   proc == "com.android.vending";
        for (const auto& e : sc.playstore) {
            if (procMatches(e, proc) || proc.rfind(e + ".", 0) == 0) return true;
        }
        return false;
    }
    return true;
}
static bool inDrmScope(const ScopeConfig& sc, const std::string& proc) {
    if (!sc.drm_targets.empty()) {
        for (const auto& e : sc.drm_targets) if (procMatches(e, proc)) return true;
        return false;
    }
    return inScope(sc, proc);
}

static jint   (*orig_drm_getSecurityLevel)(JNIEnv*, jobject) = nullptr;
static jint   (*orig_drm_getSecurityLevelSession)(JNIEnv*, jobject, jbyteArray) = nullptr;
static jstring(*orig_drm_getPropertyString)(JNIEnv*, jobject, jstring) = nullptr;
static int         g_drm_level_int = 0;
static const char* g_drm_level_str = nullptr;

static jint drm_getSecurityLevel(JNIEnv* env, jobject thiz) {
    if (g_drm_level_int) return g_drm_level_int;
    if (orig_drm_getSecurityLevel) return orig_drm_getSecurityLevel(env, thiz);
    return 0;
}

static jint drm_getSecurityLevelSession(JNIEnv* env, jobject thiz, jbyteArray sessionId) {
    if (g_drm_level_int) return g_drm_level_int;
    if (orig_drm_getSecurityLevelSession) return orig_drm_getSecurityLevelSession(env, thiz, sessionId);
    return 0;
}

static jstring drm_getPropertyString(JNIEnv* env, jobject thiz, jstring name) {
    if (g_drm_level_str && name) {
        const char* n = env->GetStringUTFChars(name, nullptr);
        const bool match = n && std::string(n) == "securityLevel";
        if (n) env->ReleaseStringUTFChars(name, n);
        if (match) return env->NewStringUTF(g_drm_level_str);
    }
    if (orig_drm_getPropertyString) return orig_drm_getPropertyString(env, thiz, name);
    return env->NewStringUTF("");
}

static bool isAppProcess(jint uid) {
    const jint appId = uid % 100000;
    return appId >= 10000 && appId < 20000;
}

static bool processInPackage(const std::string& proc, const std::string& pkg) {
    if (proc == pkg) return true;
    if (proc.size() <= pkg.size() + 1) return false;
    if (proc.compare(0, pkg.size(), pkg) != 0) return false;
    const char sep = proc[pkg.size()];
    return sep == ':' || sep == '.';
}

static bool packageDataDirMatches(const std::string& path, const std::string& pkg) {
    const bool rootOk = path.rfind("/data/data/", 0) == 0 ||
                        path.rfind("/data/user/", 0) == 0 ||
                        path.rfind("/data/user_de/", 0) == 0 ||
                        path.rfind("/mnt/expand/", 0) == 0;
    if (!rootOk) return false;
    const std::string suffix = "/" + pkg;
    return path.size() > suffix.size() &&
           path.compare(path.size() - suffix.size(), suffix.size(), suffix) == 0;
}

static bool resCertTarget(const std::string& proc, const std::string& dataDir) {
    static const char* const packages[] = {
        "com.google.android.gms", "com.android.vending", "dev.ommega.resprobe"
    };
    for (const char* pkg : packages) {
        if (!processInPackage(proc, pkg)) continue;
        if (dataDir.empty() || packageDataDirMatches(dataDir, pkg)) return true;
    }
    return false;
}

static std::string readJavaString(JNIEnv* env, jstring value) {
    if (!env || !value) return std::string();
    const char* s = env->GetStringUTFChars(value, nullptr);
    if (!s) return std::string();
    std::string out(s);
    env->ReleaseStringUTFChars(value, s);
    return out;
}

class COPGVDModule : public zygisk::ModuleBase {
private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
    JavaVM* jvm = nullptr;

    void refreshEnv() {
        if (jvm) jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
    }

    DeviceInfo spoof_info{};
    ScopeConfig scope_cfg;
    Config cfg_device;
    std::set<std::string> cfg_del;
    std::map<std::string, std::string> build_prop_values;
    Config cfg_effective;
    std::set<std::string> del_effective;
    std::string current_proc;
    bool cfg_ok = false;
    bool keep_resident = false;
    bool restrict_global = false;
    bool flag_patch_sync = true;
    bool flag_roots_array = true;
    bool roots_hook_installed = false;
    // Version policy + ROM version resolved in preAppSpecialize while the
    // process still runs with zygote privileges, then reused in postAppSpecialize.
    RomVersion cached_rom;
    VersionPolicy cached_policy = VersionPolicy::Never;

    bool isGlobalField(const char* key) const {
        for (const auto& k : scope_cfg.global_fields) if (k == key) return true;
        return false;
    }

    void loadFlags() {
        flag_patch_sync = true;
        flag_roots_array = true;
        std::string text;
        if (!requestCompanion(api, OP_FLAGS, text)) return;
        size_t start = 0;
        while (start < text.size()) {
            size_t nl = text.find('\n', start);
            if (nl == std::string::npos) nl = text.size();
            std::string line = text.substr(start, nl - start);
            start = nl + 1;
            const size_t eq = line.find('=');
            if (eq == std::string::npos) continue;
            const std::string key = trim(line.substr(0, eq));
            const bool enabled = trim(line.substr(eq + 1)) != "0";
            if (key == "patch_sync") flag_patch_sync = enabled;
            else if (key == "roots_array") flag_roots_array = enabled;
        }
    }

    bool loadConfig() {
        Config device;
        std::set<std::string> del;
        ScopeConfig scope;
        std::string text;
        if (!requestCompanion(api, OP_PROFILE, text)) return false;
        if (!parseConfigText(text, device, &del, &scope)) return false;
        cfg_device = std::move(device);
        cfg_del = std::move(del);
        scope_cfg = std::move(scope);
        g_verbose = scope_cfg.verbose_logs;
        cached_rom = readRomVersion();
        cached_policy = readVersionPolicy(text);
        return true;
    }

    void loadBuildProp() {
        build_prop_values.clear();
        std::string text;
        if (!requestCompanion(api, OP_BUILD_PROP, text) || text.empty()) return;
        parseBuildProp(text, build_prop_values);
        LOGV("build.prop loaded: %zu properties", build_prop_values.size());
    }

    void syncSecurityPatch() {
        if (!env) return;
        if (env->ExceptionCheck()) env->ExceptionClear();
        char prop[PROP_VALUE_MAX] = {0};
        if (__system_property_get("ro.build.version.security_patch", prop) <= 0) return;
        jclass version = env->FindClass("android/os/Build$VERSION");
        if (!version) {
            env->ExceptionClear();
            return;
        }
        jfieldID fid = env->GetStaticFieldID(version, "SECURITY_PATCH", "Ljava/lang/String;");
        if (!fid || env->ExceptionCheck()) {
            env->ExceptionClear();
            env->DeleteLocalRef(version);
            return;
        }
        auto current = static_cast<jstring>(env->GetStaticObjectField(version, fid));
        bool same = false;
        if (current) {
            const char* chars = env->GetStringUTFChars(current, nullptr);
            if (chars) {
                same = std::string(chars) == prop;
                env->ReleaseStringUTFChars(current, chars);
            }
            env->DeleteLocalRef(current);
        }
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            env->DeleteLocalRef(version);
            return;
        }
        if (!same) {
            jstring patched = env->NewStringUTF(prop);
            if (patched) {
                env->SetStaticObjectField(version, fid, patched);
                env->DeleteLocalRef(patched);
            }
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
        env->DeleteLocalRef(version);
    }

    void spoofDevice() {
        jclass buildClass = env->FindClass("android/os/Build");
        if (!buildClass) {
            env->ExceptionClear();
            return;
        }

        auto getField = [this](jclass cls, const char* name, const char* sig) -> jfieldID {
            jfieldID id = env->GetStaticFieldID(cls, name, sig);
            if (env->ExceptionCheck()) env->ExceptionClear();
            return id;
        };

        jfieldID build_modelField = getField(buildClass, "MODEL", "Ljava/lang/String;");
        jfieldID build_brandField = getField(buildClass, "BRAND", "Ljava/lang/String;");
        jfieldID build_deviceField = getField(buildClass, "DEVICE", "Ljava/lang/String;");
        jfieldID build_manufacturerField = getField(buildClass, "MANUFACTURER", "Ljava/lang/String;");
        jfieldID build_fingerprintField = getField(buildClass, "FINGERPRINT", "Ljava/lang/String;");
        jfieldID build_productField = getField(buildClass, "PRODUCT", "Ljava/lang/String;");
        jfieldID build_boardField = getField(buildClass, "BOARD", "Ljava/lang/String;");
        jfieldID build_bootloaderField = getField(buildClass, "BOOTLOADER", "Ljava/lang/String;");
        jfieldID build_hardwareField = getField(buildClass, "HARDWARE", "Ljava/lang/String;");
        jfieldID build_idField = getField(buildClass, "ID", "Ljava/lang/String;");
        jfieldID build_displayField = getField(buildClass, "DISPLAY", "Ljava/lang/String;");
        jfieldID build_hostField = getField(buildClass, "HOST", "Ljava/lang/String;");
        jfieldID build_odm_skuField = getField(buildClass, "ODM_SKU", "Ljava/lang/String;");
        jfieldID build_skuField = getField(buildClass, "SKU", "Ljava/lang/String;");
        jfieldID build_tagsField = getField(buildClass, "TAGS", "Ljava/lang/String;");
        jfieldID build_timeField = getField(buildClass, "TIME", "J");
        jfieldID build_typeField = getField(buildClass, "TYPE", "Ljava/lang/String;");
        jfieldID build_userField = getField(buildClass, "USER", "Ljava/lang/String;");

        jclass versionClass = env->FindClass("android/os/Build$VERSION");
        jfieldID build_version_releaseField = nullptr;
        jfieldID build_version_sdk_intField = nullptr;
        jfieldID build_version_codenameField = nullptr;
        jfieldID build_version_incrementalField = nullptr;
        jfieldID build_version_sdkField = nullptr;
        jfieldID build_version_sdk_int_fullField = nullptr;
        jfieldID build_version_security_patchField = nullptr;
        jfieldID build_version_release_or_codenameField = nullptr;
        jfieldID build_version_release_or_preview_displayField = nullptr;
        jfieldID build_version_device_initial_sdk_intField = nullptr;

        if (versionClass) {
            build_version_releaseField = getField(versionClass, "RELEASE", "Ljava/lang/String;");
            build_version_sdk_intField = getField(versionClass, "SDK_INT", "I");
            build_version_codenameField = getField(versionClass, "CODENAME", "Ljava/lang/String;");
            build_version_incrementalField = getField(versionClass, "INCREMENTAL", "Ljava/lang/String;");
            build_version_sdkField = getField(versionClass, "SDK", "Ljava/lang/String;");
            build_version_sdk_int_fullField = getField(versionClass, "SDK_INT_FULL", "I");
            build_version_security_patchField = getField(versionClass, "SECURITY_PATCH", "Ljava/lang/String;");
            build_version_release_or_codenameField = getField(versionClass, "RELEASE_OR_CODENAME", "Ljava/lang/String;");
            build_version_release_or_preview_displayField = getField(versionClass, "RELEASE_OR_PREVIEW_DISPLAY", "Ljava/lang/String;");
            build_version_device_initial_sdk_intField = getField(versionClass, "DEVICE_INITIAL_SDK_INT", "I");
        }

        Config& device = cfg_effective;
        std::set<std::string>& del = del_effective;
        if (!cfg_ok) {
            env->DeleteLocalRef(buildClass);
            if (versionClass) env->DeleteLocalRef(versionClass);
            return;
        }

        {
            if (!device.empty()) {

                if (device.count("TIMESTAMP")) {
                    long long ts;
                    if (parseInt(get(device, "TIMESTAMP"), ts)) spoof_info.time = ts * 1000;
                }

                const RomVersion& rom = cached_rom;
                const VersionPolicy policy = cached_policy;
                auto allowed = [&rom, policy](const char* field, const std::string& value) {
                    if (policy == VersionPolicy::Never) return false;
                    const std::string f(field);
                    // The numeric SDK is NEVER raised above the real framework SDK, under any
                    // policy INCLUDING Force: claiming a higher SDK makes apps call APIs the real
                    // framework lacks and softloops the device, and it has no legitimate use (Play
                    // Integrity wants the SDK to match the real device). The cap applies even under
                    // Force; Force still forces the string version fields (release/codename) below.
                    if (f == "SDK_INT" || f == "SDK_FULL") {
                        if (rom.sdk == 0) return false;
                        long long v;
                        const size_t dot = value.find('.');
                        return parseInt(dot == std::string::npos ? value : value.substr(0, dot), v)
                               && v <= rom.sdk;
                    }
                    if (policy == VersionPolicy::Force) return true;
                    if (f == "ANDROID_VERSION") return !rom.release.empty() && value == rom.release;
                    if (f == "CODENAME") return !rom.codename.empty() && value == rom.codename;
                    return false;
                };

                const std::string cfg_codename = get(device, "CODENAME");
                if (!trim(cfg_codename).empty() && allowed("CODENAME", cfg_codename)) {
                    spoof_info.version_codename = cfg_codename;
                }

                if (device.count("ANDROID_VERSION")) {
                    const std::string value = get(device, "ANDROID_VERSION");
                    if (allowed("ANDROID_VERSION", value)) spoof_info.android_version = value;
                }

                if (device.count("SDK_INT")) {
                    const std::string value = get(device, "SDK_INT");
                    long long v;
                    if (allowed("SDK_INT", value) && parseInt(value, v)) {
                        spoof_info.version_sdk_int = static_cast<int>(v);
                        spoof_info.version_sdk = std::to_string(spoof_info.version_sdk_int);
                    }
                }

                if (device.count("SDK_FULL")) {
                    const std::string value = get(device, "SDK_FULL");
                    if (allowed("SDK_FULL", value)) {
                        const auto dot_position = value.find('.');
                        long long major = 0, minor = 0;
                        const bool okMajor = parseInt(dot_position == std::string::npos ? value : value.substr(0, dot_position), major);
                        const bool okMinor = dot_position == std::string::npos || parseInt(value.substr(dot_position + 1), minor);
                        if (okMajor && okMinor) spoof_info.version_sdk_int_full = static_cast<int>(major * 100000 + minor);
                    }
                }
                if (!spoof_info.version_sdk_int_full && spoof_info.version_sdk_int) {
                    spoof_info.version_sdk_int_full = spoof_info.version_sdk_int * 100000;
                }

                if (device.count("FIRST_API_LEVEL") && !del.count("FIRST_API_LEVEL")) {
                    long long v;
                    if (parseInt(get(device, "FIRST_API_LEVEL"), v)) {
                        spoof_info.version_device_initial_sdk_int = static_cast<int>(v);
                    }
                }

                if (!spoof_info.version_codename.empty() || !spoof_info.android_version.empty()) {
                    const std::string cod = spoof_info.version_codename.empty()
                                          ? rom.codename : spoof_info.version_codename;
                    const std::string rel = spoof_info.android_version.empty()
                                          ? rom.release : spoof_info.android_version;
                    spoof_info.version_release_or_codename = releaseOrCodename(cod, rel);
                    spoof_info.version_release_or_preview_display = spoof_info.version_release_or_codename;
                }
            }
        }

        auto setStr = [this](jclass thisClass, jfieldID field, const std::string& value) {
            if (restrict_global) return;
            if (!field || trim(value).empty()) return;
            jstring js = env->NewStringUTF(value.c_str());
            if (!js || env->ExceptionCheck()) {
                env->ExceptionClear();
                return;
            }
            env->SetStaticObjectField(thisClass, field, js);
            env->DeleteLocalRef(js);
            if (env->ExceptionCheck()) env->ExceptionClear();
        };

        auto setFixedStr = [this](jclass cls, jfieldID field, const std::string& value) {
            if (restrict_global || !field) return;
            jstring js = env->NewStringUTF(value.c_str());
            if (!js || env->ExceptionCheck()) {
                env->ExceptionClear();
                return;
            }
            env->SetStaticObjectField(cls, field, js);
            env->DeleteLocalRef(js);
            if (env->ExceptionCheck()) env->ExceptionClear();
        };
        auto applyTemplateStr = [&](jclass cls, jfieldID field, const char* key,
                                    const char* prop_key) {
            if (!field) return;
            if (restrict_global && !isGlobalField(key)) return;
            if (del.count(key)) {
                env->SetStaticObjectField(cls, field, nullptr);
                if (env->ExceptionCheck()) env->ExceptionClear();
                return;
            }
            std::string value;
            auto it = device.find(key);
            if (it != device.end()) value = it->second;
            else if (prop_key) {
                auto pit = build_prop_values.find(prop_key);
                if (pit != build_prop_values.end()) value = pit->second;
            }
            setFixedStr(cls, field, value);
        };
        auto setInt = [this](jclass thisClass, jfieldID field, int value) {
            if (restrict_global) return;
            if (!field || value == 0) return;
            env->SetStaticIntField(thisClass, field, value);
            if (env->ExceptionCheck()) env->ExceptionClear();
        };

        auto setLong = [this](jclass thisClass, jfieldID field, int64_t value) {
            if (restrict_global) return;
            if (!field || value == 0) return;
            env->SetStaticLongField(thisClass, field, value);
            if (env->ExceptionCheck()) env->ExceptionClear();
        };

        auto resolved = [&device, &del](const char* key) -> std::string {
            if (del.count(key)) return std::string();
            auto it = device.find(key);
            return it == device.end() ? std::string() : it->second;
        };
        auto applyStr = [this, &device, &del](jclass cls, jfieldID field, const char* key,
                                              const std::string& fallback = std::string()) {
            if (!field) return;
            if (restrict_global && !isGlobalField(key)) return;
            if (del.count(key)) {
                env->SetStaticObjectField(cls, field, nullptr);
                if (env->ExceptionCheck()) env->ExceptionClear();
                return;
            }
            std::string value;
            auto it = device.find(key);
            if (it != device.end()) value = it->second;
            else if (!fallback.empty()) value = fallback;
            else return;
            jstring js = env->NewStringUTF(value.c_str());
            if (!js || env->ExceptionCheck()) { env->ExceptionClear(); return; }
            env->SetStaticObjectField(cls, field, js);
            env->DeleteLocalRef(js);
            if (env->ExceptionCheck()) env->ExceptionClear();
        };
        applyStr(buildClass, build_modelField, "MODEL");
        applyStr(buildClass, build_brandField, "BRAND");
        applyStr(buildClass, build_deviceField, "DEVICE");
        applyStr(buildClass, build_manufacturerField, "MANUFACTURER");
        applyStr(buildClass, build_fingerprintField, "FINGERPRINT");
        applyStr(buildClass, build_productField, "PRODUCT");
        applyStr(buildClass, getField(buildClass, "BRAND_FOR_ATTESTATION", "Ljava/lang/String;"), "BRAND");
        applyStr(buildClass, getField(buildClass, "DEVICE_FOR_ATTESTATION", "Ljava/lang/String;"), "DEVICE");
        applyStr(buildClass, getField(buildClass, "PRODUCT_FOR_ATTESTATION", "Ljava/lang/String;"), "PRODUCT");
        applyStr(buildClass, getField(buildClass, "MANUFACTURER_FOR_ATTESTATION", "Ljava/lang/String;"), "MANUFACTURER");
        applyStr(buildClass, getField(buildClass, "MODEL_FOR_ATTESTATION", "Ljava/lang/String;"), "MODEL");
        applyStr(buildClass, build_boardField, "BOARD");
        applyTemplateStr(buildClass, build_bootloaderField, "BOOTLOADER", "ro.bootloader");
        applyTemplateStr(buildClass, build_hardwareField, "HARDWARE", "ro.hardware");
        applyStr(buildClass, build_idField, "ID");
        applyStr(buildClass, build_displayField, "DISPLAY");
        applyStr(buildClass, build_hostField, "HOST");
        applyTemplateStr(buildClass, build_odm_skuField, "ODM_SKU", "ro.boot.product.hardware.sku");
        applyTemplateStr(buildClass, build_skuField, "SKU", "ro.boot.hardware.sku");
        applyStr(buildClass, build_userField, "USER");
        applyTemplateStr(buildClass, getField(buildClass, "SOC_MANUFACTURER", "Ljava/lang/String;"),
                         "SOC_MANUFACTURER", "ro.soc.manufacturer");
        applyTemplateStr(buildClass, getField(buildClass, "SOC_MODEL", "Ljava/lang/String;"),
                         "SOC_MODEL", "ro.soc.model");
        setLong(buildClass, build_timeField, spoof_info.time);
        setStr(buildClass, build_tagsField, "release-keys");
        setStr(buildClass, build_typeField, "user");
        auto setBool = [this](jclass cls, jfieldID field, bool value) {
            if (restrict_global || !field) return;
            env->SetStaticBooleanField(cls, field, value ? JNI_TRUE : JNI_FALSE);
            if (env->ExceptionCheck()) env->ExceptionClear();
        };
        setBool(buildClass, getField(buildClass, "IS_ENG", "Z"), false);
        setBool(buildClass, getField(buildClass, "IS_USERDEBUG", "Z"), false);
        setBool(buildClass, getField(buildClass, "IS_USER", "Z"), true);

        if (versionClass) {
            setStr(versionClass, build_version_codenameField, spoof_info.version_codename);
            applyStr(versionClass, build_version_incrementalField, "INCREMENTAL");
            setStr(versionClass, build_version_sdkField, spoof_info.version_sdk);
            setInt(versionClass, build_version_sdk_int_fullField, spoof_info.version_sdk_int_full);
            applyStr(versionClass, build_version_security_patchField, "SECURITY_PATCH");
            setStr(versionClass, build_version_releaseField, spoof_info.android_version);
            setInt(versionClass, build_version_sdk_intField, spoof_info.version_sdk_int);
            setStr(versionClass, build_version_release_or_codenameField, spoof_info.version_release_or_codename);
            setStr(versionClass, build_version_release_or_preview_displayField, spoof_info.version_release_or_preview_display);
            setInt(versionClass, build_version_device_initial_sdk_intField, spoof_info.version_device_initial_sdk_int);
        }

        if (g_verbose && !restrict_global) {
            auto readStr = [this](jclass cls, jfieldID field) -> std::string {
                if (!field) return std::string();
                auto s = static_cast<jstring>(env->GetStaticObjectField(cls, field));
                if (!s) return std::string();
                const char* chars = env->GetStringUTFChars(s, nullptr);
                std::string out = chars ? chars : "";
                if (chars) env->ReleaseStringUTFChars(s, chars);
                env->DeleteLocalRef(s);
                if (env->ExceptionCheck()) env->ExceptionClear();
                return out;
            };
            const std::string model = readStr(buildClass, build_modelField);
            const std::string brand = readStr(buildClass, build_brandField);
            const std::string fp = readStr(buildClass, build_fingerprintField);
            const std::string patch = readStr(versionClass, build_version_security_patchField);
            LOGV("spoof readback: model=%s brand=%s patch=%s fp=%s",
                 model.c_str(), brand.c_str(), patch.c_str(), fp.c_str());
        }
        env->DeleteLocalRef(buildClass);
        if (versionClass) env->DeleteLocalRef(versionClass);
    }

    void installPropHook() {
        if (scope_cfg.motor_prop_hook && scope_cfg.prop_method == "mmap") {
            const bool ok = copgvd::propvirt::install(cfg_effective, &build_prop_values);
            LOGV("prop hook install: ok=%d build_props=%zu", ok ? 1 : 0, build_prop_values.size());
        }
    }

    void installDrmHook() {
        if (!scope_cfg.motor_drm) return;
        const std::string lvl = get(cfg_device, "DRM_SECURITY_LEVEL", "L1");
        const bool l3 = (lvl == "L3" || lvl == "l3");
        g_drm_level_int = l3 ? 1 : 3;
        g_drm_level_str = l3 ? "L3" : "L1";
        JNINativeMethod methods[] = {
            {"getSecurityLevel", "()I", (void*)drm_getSecurityLevel},
            {"getSecurityLevel", "([B)I", (void*)drm_getSecurityLevelSession},
            {"getPropertyString", "(Ljava/lang/String;)Ljava/lang/String;", (void*)drm_getPropertyString},
        };
        api->hookJniNativeMethods(env, "android/media/MediaDrm", methods, 3);
        orig_drm_getSecurityLevel        = (jint(*)(JNIEnv*, jobject)) methods[0].fnPtr;
        orig_drm_getSecurityLevelSession = (jint(*)(JNIEnv*, jobject, jbyteArray)) methods[1].fnPtr;
        orig_drm_getPropertyString       = (jstring(*)(JNIEnv*, jobject, jstring)) methods[2].fnPtr;
        keep_resident = true;
    }

    std::string niceName(const zygisk::AppSpecializeArgs* args) {
        if (!args || !args->nice_name) return std::string();
        return readJavaString(env, args->nice_name);
    }

    bool engineActive() const {
        return scope_cfg.motor_jni ||
               (scope_cfg.motor_prop_hook && scope_cfg.prop_method == "mmap");
    }

    void applyEngines() {
        cfg_effective = cfg_device;
        del_effective = cfg_del;
        if (!current_proc.empty()) {
            auto it = scope_cfg.process_overrides.find(current_proc);
            if (it != scope_cfg.process_overrides.end())
                for (const auto& kv : it->second) {
                    cfg_effective[kv.first] = kv.second;
                    del_effective.erase(kv.first);
                }
        }
        LOGV("applyEngines: proc=%s effective_fields=%zu del=%zu",
             current_proc.empty() ? "(global)" : current_proc.c_str(),
             cfg_effective.size(), del_effective.size());
        if (scope_cfg.motor_jni) spoofDevice();
        if (scope_cfg.motor_prop_hook) installPropHook();
    }

    void spoofGlobalFields() {
        if (!scope_cfg.motor_jni || scope_cfg.global_fields.empty()) return;
        cfg_effective = cfg_device;
        del_effective = cfg_del;
        restrict_global = true;
        spoofDevice();
        restrict_global = false;
    }

public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        this->api = api;
        this->env = env;
        if (env) env->GetJavaVM(&jvm);
        // The profile and switches are fetched from the root companion in
        // preAppSpecialize; onLoad does not touch any files.
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        refreshEnv();
        if (!args || !isAppProcess(args->uid)) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        loadFlags();
        if (flag_patch_sync) syncSecurityPatch();
        const std::string proc = niceName(args);
        std::string dataDir;
        if (args) dataDir = readJavaString(env, args->app_data_dir);
        cfg_ok = loadConfig();
        if (!cfg_ok) {
            scope_cfg = ScopeConfig{};
            cfg_device.clear();
            cfg_del.clear();
            cached_rom = RomVersion{};
            cached_policy = VersionPolicy::Never;
        }
        loadBuildProp();
        const bool inMain = cfg_ok && inScope(scope_cfg, proc) && engineActive();
        const bool inDrm = cfg_ok && scope_cfg.motor_drm && inDrmScope(scope_cfg, proc);
        if (flag_roots_array && resCertTarget(proc, dataDir)) {
            std::string payload;
            if (requestCompanion(api, OP_CERTS, payload) && !payload.empty()) {
                std::vector<std::string> certs;
                size_t start = 0;
                while (start <= payload.size()) {
                    size_t nl = payload.find('\n', start);
                    if (nl == std::string::npos) nl = payload.size();
                    std::string line = payload.substr(start, nl - start);
                    if (!line.empty()) certs.push_back(line);
                    if (nl == payload.size()) break;
                    start = nl + 1;
                }
                LOGV("roots target: proc=%s certs=%zu", proc.c_str(), certs.size());
                if (!certs.empty() && ommega_roots::install(env, certs, g_verbose)) {
                    roots_hook_installed = true;
                    keep_resident = true;
                }
            } else {
                LOGV("roots target: proc=%s certs unavailable", proc.c_str());
            }
        }
        if (!inMain && !inDrm && !roots_hook_installed) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        if (inMain) api->setOption(zygisk::FORCE_DENYLIST_UNMOUNT);
        current_proc = proc;
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs* args) override {
        refreshEnv();
        const std::string proc = niceName(args);
        const bool inMain = cfg_ok && inScope(scope_cfg, proc) && engineActive();
        const bool inDrm = cfg_ok && scope_cfg.motor_drm && inDrmScope(scope_cfg, proc);
        LOGV("postAppSpecialize: proc=%s inScope=%d inDrm=%d", proc.c_str(), inMain, inDrm);
        if (inMain) { current_proc = proc; applyEngines(); }
        if (inDrm) installDrmHook();
        if (!keep_resident) api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
};

static void companionEntry(int socket) { companionHandler(socket); }

REGISTER_ZYGISK_COMPANION(companionEntry)
REGISTER_ZYGISK_MODULE(COPGVDModule)
