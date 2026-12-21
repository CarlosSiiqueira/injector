#include "spoofvals.h"
#include <windows.h>
#include <mutex>
#include <cstring>
#include <cctype>

static std::mutex g_rngMutex;
static const char* HEX = "0123456789ABCDEF";

SpoofValues::SpoofValues(const SpoofConfig& cfg) : cfg_(cfg) {
    LARGE_INTEGER li; QueryPerformanceCounter(&li);
    rngState_ = (uint64_t)li.QuadPart ^ ((uint64_t)GetCurrentProcessId() << 32) ^ 0x9E3779B97F4A7C15ull;
    if (rngState_ == 0) rngState_ = 0xDEADBEEFCAFEBABEull;
}

uint32_t SpoofValues::NextRand() {
    // xorshift64
    uint64_t x = rngState_;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rngState_ = x;
    return (uint32_t)(x >> 32);
}

void SpoofValues::RandBytes(unsigned char* p, int n) {
    for (int i = 0; i < n; i++) p[i] = (unsigned char)(NextRand() & 0xFF);
}

std::string SpoofValues::RandHex(int length) {
    std::string s(length, '0');
    for (int i = 0; i < length; i++) s[i] = HEX[NextRand() & 0x0F];
    return s;
}

uint64_t SpoofValues::Fnv1a(const char* prefix, const char* source) {
    uint64_t h = 1469598103934665603ull;
    auto mix = [&](const char* str) {
        for (const char* p = str; p && *p; ++p) { h ^= (unsigned char)*p; h *= 1099511628211ull; }
    };
    mix(prefix); mix(source);
    return h;
}

// ---- UUID ----------------------------------------------------------------

static bool ParseUuid(const std::wstring& s, unsigned char out[16]) {
    // Aceita "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx". Preenche em ordem de GUID
    // de memoria (Data1 LE, Data2 LE, Data3 LE, Data4 como esta) para casar o
    // que GetSystemFirmwareTable devolve (System.Guid(byte[]) do harness usa a
    // mesma ordem de Guid.ToByteArray()).
    int hex[32], hi = 0;
    for (wchar_t c : s) {
        if (c == L'-') continue;
        int v;
        if (c >= L'0' && c <= L'9') v = c - L'0';
        else if (c >= L'a' && c <= L'f') v = 10 + (c - L'a');
        else if (c >= L'A' && c <= L'F') v = 10 + (c - L'A');
        else return false;
        if (hi >= 32) return false;
        hex[hi++] = v;
    }
    if (hi != 32) return false;
    unsigned char b[16];
    for (int i = 0; i < 16; i++) b[i] = (unsigned char)((hex[i*2] << 4) | hex[i*2+1]);
    // b[] esta em ordem "big-endian textual"; converte para ordem de Guid.
    GUID g;
    g.Data1 = ((DWORD)b[0]<<24)|((DWORD)b[1]<<16)|((DWORD)b[2]<<8)|b[3];
    g.Data2 = (WORD)(((WORD)b[4]<<8)|b[5]);
    g.Data3 = (WORD)(((WORD)b[6]<<8)|b[7]);
    for (int i = 0; i < 8; i++) g.Data4[i] = b[8+i];
    memcpy(out, &g, 16);
    return true;
}

void SpoofValues::NextSystemUuid(const char* source, unsigned char out[16]) {
    std::lock_guard<std::mutex> lk(g_rngMutex);
    switch (cfg_.mode) {
    case SpoofMode::InvalidFormat:
        memset(out, 0, 16);
        return;
    case SpoofMode::Fixed:
        if (!cfg_.fixedUuid.empty() && ParseUuid(cfg_.fixedUuid, out)) return;
        { GUID g = {0x11111111,0x1111,0x1111,{0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11}};
          memcpy(out, &g, 16); }
        return;
    case SpoofMode::PerProcess:
        if (!hasPerProcUuid_) {
            if (!cfg_.fixedUuid.empty() && ParseUuid(cfg_.fixedUuid, perProcUuid_)) {}
            else RandBytes(perProcUuid_, 16);
            hasPerProcUuid_ = true;
        }
        memcpy(out, perProcUuid_, 16);
        return;
    case SpoofMode::PerCall:
        RandBytes(out, 16);
        return;
    case SpoofMode::Divergent: {
        uint64_t h = Fnv1a("divergent:", source);
        for (int i = 0; i < 16; i++) { out[i] = (unsigned char)(h & 0xFF); h = h * 1099511628211ull + 0x100000001b3ull; }
        return;
    }
    }
    memset(out, 0, 16);
}

// ---- Disk serial ----------------------------------------------------------

std::string SpoofValues::NextDiskSerial(const char* source, int length) {
    if (length <= 0) length = 1;
    std::lock_guard<std::mutex> lk(g_rngMutex);
    switch (cfg_.mode) {
    case SpoofMode::InvalidFormat:
        return std::string(length, '0');
    case SpoofMode::Fixed: {
        std::string seed = cfg_.fixedDiskSerial.empty() ? std::string("FIXEDDISK0") : cfg_.fixedDiskSerial;
        std::string s(length, '0');
        for (int i = 0; i < length; i++) s[i] = seed[i % (int)seed.size()];
        return s;
    }
    case SpoofMode::PerProcess:
        if (perProcDisk_.empty()) {
            if (!cfg_.fixedDiskSerial.empty()) {
                std::string& seed = cfg_.fixedDiskSerial;
                std::string s(length, '0');
                for (int i = 0; i < length; i++) s[i] = seed[i % (int)seed.size()];
                perProcDisk_ = s;
            } else {
                perProcDisk_ = RandHex(length);
            }
        }
        // Ajusta ao tamanho pedido (serial pode vir com tamanhos diferentes).
        if ((int)perProcDisk_.size() < length) {
            std::string s = perProcDisk_;
            while ((int)s.size() < length) s += perProcDisk_;
            return s.substr(0, length);
        }
        return perProcDisk_.substr(0, length);
    case SpoofMode::PerCall:
        return RandHex(length);
    case SpoofMode::Divergent: {
        uint64_t h = Fnv1a("divergent-disk:", source);
        std::string s(length, '0');
        for (int i = 0; i < length; i++) { s[i] = HEX[h & 0x0F]; h = h * 1099511628211ull + 0x100000001b3ull; }
        return s;
    }
    }
    return std::string(length, '0');
}

// ---- MAC ------------------------------------------------------------------

static bool ParseMac(const std::string& s, unsigned char out[6]) {
    int b[6], bi = 0, cur = 0, nib = 0;
    for (char c : s) {
        if (c == ':' || c == '-') { if (nib > 0) { b[bi++] = cur; cur = 0; nib = 0; if (bi > 6) return false; } continue; }
        int v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = 10 + (c - 'a');
        else if (c >= 'A' && c <= 'F') v = 10 + (c - 'A');
        else return false;
        cur = (cur << 4) | v; nib++;
        if (nib > 2) return false;
    }
    if (nib > 0 && bi < 6) b[bi++] = cur;
    if (bi != 6) return false;
    for (int i = 0; i < 6; i++) out[i] = (unsigned char)b[i];
    return true;
}

void SpoofValues::NextMac(const char* source, unsigned char out[6]) {
    std::lock_guard<std::mutex> lk(g_rngMutex);
    switch (cfg_.mode) {
    case SpoofMode::InvalidFormat:
        memset(out, 0, 6);
        return;
    case SpoofMode::Fixed:
        if (!cfg_.fixedMac.empty() && ParseMac(cfg_.fixedMac, out)) return;
        { unsigned char m[6] = {0x02,0x11,0x11,0x11,0x11,0x11}; memcpy(out, m, 6); }
        return;
    case SpoofMode::PerProcess:
        if (!hasPerProcMac_) {
            if (!(!cfg_.fixedMac.empty() && ParseMac(cfg_.fixedMac, perProcMac_))) {
                RandBytes(perProcMac_, 6);
                perProcMac_[0] = (unsigned char)((perProcMac_[0] & 0xFC) | 0x02);
            }
            hasPerProcMac_ = true;
        }
        memcpy(out, perProcMac_, 6);
        return;
    case SpoofMode::PerCall:
        RandBytes(out, 6);
        out[0] = (unsigned char)((out[0] & 0xFC) | 0x02);
        return;
    case SpoofMode::Divergent: {
        uint64_t h = Fnv1a("divergent-mac:", source);
        for (int i = 0; i < 6; i++) { out[i] = (unsigned char)(h & 0xFF); h = h * 1099511628211ull + 0x100000001b3ull; }
        out[0] = (unsigned char)((out[0] & 0xFC) | 0x02);
        return;
    }
    }
    memset(out, 0, 6);
}
