#include "config.h"
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cwctype>

static std::string Trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

static std::string Lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return (char)std::tolower(c); });
    return s;
}

static std::vector<std::string> SplitCsv(const std::string& s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, ',')) {
        std::string t = Trim(item);
        if (!t.empty()) out.push_back(t);
    }
    return out;
}

static std::wstring Widen(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

// Caminho do arquivo de config: <dir da DLL>\hwidspoof.cfg
std::wstring ConfigPathBeside(HMODULE hModule) {
    wchar_t path[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameW(hModule, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L"hwidspoof.cfg";
    std::wstring p(path);
    size_t slash = p.find_last_of(L"\\/");
    if (slash != std::wstring::npos) p = p.substr(0, slash + 1);
    else p.clear();
    return p + L"hwidspoof.cfg";
}

SpoofConfig LoadConfigBesideModule(HMODULE hModule) {
    SpoofConfig cfg;
    try {
        std::wstring cfgPath = ConfigPathBeside(hModule);
        std::ifstream f(cfgPath.c_str());
        if (!f.is_open()) return cfg;

        std::string line;
        while (std::getline(f, line)) {
            std::string t = Trim(line);
            if (t.empty() || t[0] == '#' || t[0] == ';') continue;
            size_t eq = t.find('=');
            if (eq == std::string::npos) continue;
            std::string key = Lower(Trim(t.substr(0, eq)));
            std::string val = Trim(t.substr(eq + 1));

            if (key == "mode") {
                std::string m = Lower(val);
                if (m == "fixed") cfg.mode = SpoofMode::Fixed;
                else if (m == "perprocess") cfg.mode = SpoofMode::PerProcess;
                else if (m == "percall") cfg.mode = SpoofMode::PerCall;
                else if (m == "divergent") cfg.mode = SpoofMode::Divergent;
                else if (m == "invalidformat") cfg.mode = SpoofMode::InvalidFormat;
            } else if (key == "sources") {
                cfg.srcSmbios = cfg.srcDisk = cfg.srcMac = cfg.srcWmi = false;
                for (auto& s : SplitCsv(Lower(val))) {
                    if (s == "smbios") cfg.srcSmbios = true;
                    else if (s == "disk") cfg.srcDisk = true;
                    else if (s == "mac") cfg.srcMac = true;
                    else if (s == "wmi") cfg.srcWmi = true;
                    else if (s == "all") cfg.srcSmbios = cfg.srcDisk = cfg.srcMac = cfg.srcWmi = true;
                }
            } else if (key == "fixed.uuid") {
                cfg.fixedUuid = Widen(val);
            } else if (key == "fixed.diskserial") {
                cfg.fixedDiskSerial = val;
            } else if (key == "fixed.mac") {
                cfg.fixedMac = val;
            } else if (key == "logpath") {
                cfg.logPath = Widen(val);
            }
            // 'targets' e lido pelo injetor (C#), nao pela DLL.
        }
    } catch (...) {
        // nunca derrubar o alvo por causa de config
    }
    return cfg;
}
