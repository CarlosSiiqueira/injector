// Os 4 hooks de HWID em C++ x86, via MinHook. Port 1:1 da logica dos *Hook.cs
// do harness, usando os headers reais do Windows (offsets x86 corretos).
// Regras de ouro: chamar original primeiro; nunca propagar excecao; filtrar
// cedo; nunca derrubar o alvo.
#define _WIN32_DCOM
#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winioctl.h>
#include <wbemidl.h>
#include <oleauto.h>
#include <string>
#include <mutex>
#include <cstdio>
#include <cstdarg>
#include "MinHook.h"
#include "config.h"
#include "spoofvals.h"

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")

static SpoofConfig g_cfg;
static SpoofValues* g_vals = nullptr;
static std::wstring g_logPath;
static std::mutex g_logMutex;

static void Log(const char* fmt, ...) {
    if (g_logPath.empty()) return;
    char buf[512];
    va_list ap; va_start(ap, fmt);
    _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    std::lock_guard<std::mutex> lk(g_logMutex);
    HANDLE h = CreateFileW(g_logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, nullptr, FILE_END);
    char line[600];
    int n = _snprintf_s(line, sizeof(line), _TRUNCATE, "[pid %lu] %s\r\n", GetCurrentProcessId(), buf);
    DWORD wr; WriteFile(h, line, n, &wr, nullptr);
    CloseHandle(h);
}

// ===== 1) GetSystemFirmwareTable (SMBIOS UUID) ============================

typedef UINT (WINAPI *GSFT_t)(DWORD, DWORD, PVOID, DWORD);
static GSFT_t o_GSFT = nullptr;
static const DWORD PROVIDER_RSMB = 0x52534D42; // 'RSMB'

static void RewriteSystemUuid(BYTE* p, UINT written) {
    DWORD tableLen = *(DWORD*)(p + 4);
    BYTE* table = p + 8;
    long end = (long)min((long)written - 8, (long)tableLen);
    long pos = 0;
    while (pos + 4 <= end) {
        BYTE type = table[pos];
        BYTE len = table[pos + 1];
        if (len < 4) break;
        if (type == 127) break;
        if (type == 1 && len >= 0x18 && pos + 0x08 + 16 <= end) {
            unsigned char fake[16];
            g_vals->NextSystemUuid("smbios", fake);
            memcpy(table + pos + 0x08, fake, 16);
            Log("smbios uuid reescrito");
            return;
        }
        long next = pos + len;
        while (next + 1 < end && !(table[next] == 0 && table[next + 1] == 0)) next++;
        next += 2;
        pos = next;
    }
}

static UINT WINAPI h_GSFT(DWORD provider, DWORD id, PVOID buffer, DWORD size) {
    UINT written = o_GSFT(provider, id, buffer, size);
    if (provider == PROVIDER_RSMB && buffer != nullptr && written >= 8) {
        __try { RewriteSystemUuid((BYTE*)buffer, written); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    return written;
}

// ===== 2) DeviceIoControl (serial de disco por IOCTL) =====================

typedef BOOL (WINAPI *DIOC_t)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static DIOC_t o_DIOC = nullptr;

static void RewriteSerial(BYTE* outBuf, DWORD outSize) {
    DWORD serialOffset = *(DWORD*)(outBuf + 24); // STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset
    if (serialOffset == 0 || serialOffset >= outSize) return;
    BYTE* s = outBuf + serialOffset;
    int maxLen = (int)(outSize - serialOffset);
    int origLen = 0;
    while (origLen < maxLen && s[origLen] != 0) origLen++;
    if (origLen == 0) return;
    std::string fake = g_vals->NextDiskSerial("ioctl", origLen);
    for (int i = 0; i < origLen; i++) s[i] = (BYTE)(i < (int)fake.size() ? fake[i] : '0');
    Log("disk ioctl serial reescrito (%d chars)", origLen);
}

static BOOL WINAPI h_DIOC(HANDLE hDev, DWORD ioctl, LPVOID inBuf, DWORD inSize,
                          LPVOID outBuf, DWORD outSize, LPDWORD bytesRet, LPOVERLAPPED ov) {
    BOOL ok = o_DIOC(hDev, ioctl, inBuf, inSize, outBuf, outSize, bytesRet, ov);
    if (ok && ioctl == IOCTL_STORAGE_QUERY_PROPERTY && outBuf != nullptr && outSize >= 36) {
        __try {
            if (!(inBuf != nullptr && inSize >= 8 && *(DWORD*)inBuf != 0))
                RewriteSerial((BYTE*)outBuf, outSize);
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    return ok;
}

// ===== 3) GetAdaptersAddresses (MACs) =====================================

typedef ULONG (WINAPI *GAA_t)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
static GAA_t o_GAA = nullptr;

static ULONG WINAPI h_GAA(ULONG family, ULONG flags, PVOID reserved,
                          PIP_ADAPTER_ADDRESSES addrs, PULONG sizePtr) {
    ULONG r = o_GAA(family, flags, reserved, addrs, sizePtr);
    if (r == ERROR_SUCCESS && addrs != nullptr) {
        __try {
            int guard = 0;
            for (PIP_ADAPTER_ADDRESSES p = addrs; p != nullptr && guard < 1024; p = p->Next, guard++) {
                if (p->PhysicalAddressLength == 6) {
                    unsigned char mac[6];
                    g_vals->NextMac("nic", mac);
                    memcpy(p->PhysicalAddress, mac, 6);
                }
            }
            Log("mac(s) reescrito(s)");
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    return r;
}

// ===== 4) WMI IWbemClassObject::Get (serial por WMI) ======================

typedef HRESULT (STDMETHODCALLTYPE *Get_t)(void* self, LPCWSTR name, long flags,
                                           VARIANT* pVal, CIMTYPE* pType, long* plFlavor);
static Get_t o_Get = nullptr;

// Corpo com objetos C++ isolado do __try (MSVC C2712: __try nao convive com
// unwind de objetos C++ no mesmo escopo).
static void DoWmiRewrite(LPCWSTR name, VARIANT* pVal) {
    if (_wcsicmp(name, L"SerialNumber") == 0 && V_VT(pVal) == VT_BSTR) {
        BSTR oldB = V_BSTR(pVal);
        int len = (oldB == nullptr) ? 16 : (int)SysStringLen(oldB);
        if (len <= 0) len = 16;
        std::string fakeA = g_vals->NextDiskSerial("wmi", len);
        std::wstring fakeW(fakeA.begin(), fakeA.end());
        BSTR newB = SysAllocString(fakeW.c_str());
        V_BSTR(pVal) = newB;
        if (oldB != nullptr) SysFreeString(oldB);
        Log("wmi serialnumber reescrito");
    }
}

static HRESULT STDMETHODCALLTYPE h_Get(void* self, LPCWSTR name, long flags,
                                       VARIANT* pVal, CIMTYPE* pType, long* plFlavor) {
    HRESULT hr = o_Get(self, name, flags, pVal, pType, plFlavor);
    if (hr == S_OK && name != nullptr && pVal != nullptr) {
        __try { DoWmiRewrite(name, pVal); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    return hr;
}

// Resolve o endereco de IWbemClassObject::Get via bootstrap COM (slot 4).
static void* ResolveWmiGet() {
    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool didInit = SUCCEEDED(hrInit); // S_FALSE tambem conta como "ja ok"
    void* getAddr = nullptr;
    IWbemLocator* loc = nullptr;
    IWbemServices* svc = nullptr;
    IEnumWbemClassObject* en = nullptr;
    IWbemClassObject* obj = nullptr;
    BSTR bRes = nullptr, bLang = nullptr, bQuery = nullptr;
    __try {
        if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_IWbemLocator, (void**)&loc)) || !loc) __leave;
        bRes = SysAllocString(L"root\\CIMV2");
        if (FAILED(loc->ConnectServer(bRes, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc)) || !svc) __leave;
        CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                          RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        bLang = SysAllocString(L"WQL");
        bQuery = SysAllocString(L"SELECT * FROM Win32_DiskDrive");
        if (FAILED(svc->ExecQuery(bLang, bQuery, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                                  nullptr, &en)) || !en) __leave;
        ULONG got = 0;
        if (en->Next(WBEM_INFINITE, 1, &obj, &got) != S_OK || got < 1 || !obj) __leave;
        void** vtbl = *(void***)obj;   // slot 4 = Get (0 QI,1 AddRef,2 Release,3 GetQualifierSet,4 Get)
        getAddr = vtbl[4];
        // Fixa o modulo que hospeda o vtable (fastprox/wbemprox) para que ele
        // nunca seja descarregado: no launch, a thread do InstallNow sai e o MTA
        // cairia, podendo recarregar o proxy em outro endereco e invalidar o
        // hook. Com PIN, o endereco de Get permanece valido para a thread do alvo.
        if (getAddr) {
            HMODULE hHost = nullptr;
            GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                               (LPCWSTR)getAddr, &hHost);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { getAddr = nullptr; }
    if (bRes) SysFreeString(bRes);
    if (bLang) SysFreeString(bLang);
    if (bQuery) SysFreeString(bQuery);
    if (obj) obj->Release();
    if (en) en->Release();
    if (svc) svc->Release();
    if (loc) loc->Release();
    (void)didInit; // deixamos o COM inicializado para a thread; o alvo gerencia o seu
    return getAddr;
}

// ===== Instalacao ==========================================================

static bool CreateAndEnable(const char* mod, const char* fn, LPVOID detour, LPVOID* orig) {
    HMODULE h = LoadLibraryA(mod);
    if (!h) return false;
    FARPROC addr = GetProcAddress(h, fn);
    if (!addr) return false;
    if (MH_CreateHook((LPVOID)addr, detour, orig) != MH_OK) return false;
    return MH_EnableHook((LPVOID)addr) == MH_OK;
}

void InstallHooks(const SpoofConfig& cfg) {
    static volatile LONG installed = 0;
    if (InterlockedExchange(&installed, 1) != 0) return; // idempotente
    g_cfg = cfg;
    g_logPath = cfg.logPath;
    g_vals = new SpoofValues(cfg);

    if (MH_Initialize() != MH_OK) { Log("MH_Initialize falhou"); return; }

    if (cfg.srcSmbios) Log(CreateAndEnable("kernel32.dll", "GetSystemFirmwareTable", &h_GSFT, (LPVOID*)&o_GSFT) ? "hook smbios ok" : "hook smbios FALHOU");
    if (cfg.srcDisk)   Log(CreateAndEnable("kernel32.dll", "DeviceIoControl", &h_DIOC, (LPVOID*)&o_DIOC) ? "hook disk ok" : "hook disk FALHOU");
    if (cfg.srcMac)    Log(CreateAndEnable("iphlpapi.dll", "GetAdaptersAddresses", &h_GAA, (LPVOID*)&o_GAA) ? "hook mac ok" : "hook mac FALHOU");

    if (cfg.srcWmi) {
        void* getAddr = ResolveWmiGet();
        if (getAddr && MH_CreateHook(getAddr, &h_Get, (LPVOID*)&o_Get) == MH_OK
                    && MH_EnableHook(getAddr) == MH_OK)
            Log("hook wmi ok");
        else
            Log("hook wmi FALHOU/indisponivel");
    }
}

void UninstallHooks() {
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    delete g_vals; g_vals = nullptr;
}
