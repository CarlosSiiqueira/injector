// Alvo de teste nativo x86: le as 4 fontes de HWID e imprime. Sem argumento,
// le uma vez e sai. Com "loop N", le N vezes com 1s de intervalo (para testar
// o watcher injetando no meio da execucao).
#define _WIN32_DCOM
#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winioctl.h>
#include <wbemidl.h>
#include <oleauto.h>
#include <cstdio>
#include <string>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")

static void PrintUuid() {
    UINT size = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (!size) { printf("  SMBIOS UUID : (indisponivel)\n"); return; }
    BYTE* buf = (BYTE*)malloc(size);
    UINT written = GetSystemFirmwareTable('RSMB', 0, buf, size);
    const char* found = nullptr; GUID g = {0};
    if (written >= 8) {
        DWORD tableLen = *(DWORD*)(buf + 4);
        BYTE* table = buf + 8;
        long end = (long)min((long)written - 8, (long)tableLen), pos = 0;
        while (pos + 4 <= end) {
            BYTE type = table[pos], len = table[pos + 1];
            if (len < 4 || type == 127) break;
            if (type == 1 && len >= 0x18 && pos + 0x08 + 16 <= end) { memcpy(&g, table + pos + 0x08, 16); found = "ok"; break; }
            long next = pos + len;
            while (next + 1 < end && !(table[next] == 0 && table[next + 1] == 0)) next++;
            pos = next + 2;
        }
    }
    if (found) {
        wchar_t s[64]; StringFromGUID2(g, s, 64);
        printf("  SMBIOS UUID : %ls\n", s);
    } else printf("  SMBIOS UUID : (sem Type 1)\n");
    free(buf);
}

static void PrintDiskSerial() {
    HANDLE h = CreateFileW(L"\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { printf("  Disco IOCTL : (sem acesso)\n"); return; }
    STORAGE_PROPERTY_QUERY q = {}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
    BYTE out[1024] = {0}; DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), out, sizeof(out), &ret, nullptr);
    if (ok) {
        DWORD off = *(DWORD*)(out + 24);
        if (off && off < sizeof(out)) printf("  Disco IOCTL : %s\n", (char*)(out + off));
        else printf("  Disco IOCTL : (sem serial)\n");
    } else printf("  Disco IOCTL : (falha IOCTL)\n");
    CloseHandle(h);
}

static void PrintMacs() {
    ULONG size = 0;
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, nullptr, &size) != ERROR_BUFFER_OVERFLOW) { printf("  MAC(s)      : (indisponivel)\n"); return; }
    IP_ADAPTER_ADDRESSES* buf = (IP_ADAPTER_ADDRESSES*)malloc(size);
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, buf, &size) == ERROR_SUCCESS) {
        printf("  MAC(s)      : ");
        int n = 0;
        for (IP_ADAPTER_ADDRESSES* p = buf; p; p = p->Next) {
            if (p->PhysicalAddressLength == 6) {
                if (n++) printf(", ");
                BYTE* m = p->PhysicalAddress;
                printf("%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
            }
        }
        printf("%s\n", n ? "" : "(nenhum de 6 bytes)");
    } else printf("  MAC(s)      : (falha)\n");
    free(buf);
}

static void PrintWmiSerial() {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    IWbemLocator* loc = nullptr; IWbemServices* svc = nullptr; IEnumWbemClassObject* en = nullptr;
    BSTR bRes = SysAllocString(L"root\\CIMV2"), bLang = SysAllocString(L"WQL"),
         bQuery = SysAllocString(L"SELECT SerialNumber FROM Win32_DiskDrive");
    bool printed = false;
    if (SUCCEEDED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (void**)&loc)) && loc &&
        SUCCEEDED(loc->ConnectServer(bRes, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc)) && svc) {
        CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        if (SUCCEEDED(svc->ExecQuery(bLang, bQuery, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en)) && en) {
            IWbemClassObject* obj = nullptr; ULONG got = 0;
            if (en->Next(WBEM_INFINITE, 1, &obj, &got) == S_OK && obj) {
                VARIANT v; VariantInit(&v);
                if (obj->Get(L"SerialNumber", 0, &v, nullptr, nullptr) == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v)) {
                    printf("  WMI serial  : %ls\n", V_BSTR(&v)); printed = true;
                }
                VariantClear(&v); obj->Release();
            }
            en->Release();
        }
        svc->Release(); loc->Release();
    }
    if (!printed) printf("  WMI serial  : (indisponivel)\n");
    SysFreeString(bRes); SysFreeString(bLang); SysFreeString(bQuery);
}

static void ReadAll(int i) {
    printf("--- leitura %d (pid %lu) ---\n", i, GetCurrentProcessId());
    PrintUuid(); PrintDiskSerial(); PrintMacs(); PrintWmiSerial();
    fflush(stdout);
}

int main(int argc, char** argv) {
    int loops = 1;
    if (argc >= 3 && _stricmp(argv[1], "loop") == 0) loops = atoi(argv[2]);
    for (int i = 1; i <= loops; i++) {
        ReadAll(i);
        if (i < loops) Sleep(1000);
    }
    return 0;
}
