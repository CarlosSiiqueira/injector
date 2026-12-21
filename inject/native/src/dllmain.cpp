// Ponto de entrada da DLL de hook. A instalacao NAO acontece no DllMain (nem
// numa thread solta): o injetor chama a export InstallNow e ESPERA terminar,
// garantindo os hooks ativos antes de liberar o alvo (sem corrida de leitura
// precoce). DllMain so guarda o HMODULE e remove no detach.
#include <windows.h>
#include "config.h"

void InstallHooks(const SpoofConfig& cfg);
void UninstallHooks();

static HMODULE g_self = nullptr;

// Chamada pelo injetor via CreateRemoteThread (assinatura de LPTHREAD_START_ROUTINE).
// Le a config ao lado da DLL e instala os hooks, de forma sincrona. Idempotente.
extern "C" __declspec(dllexport) DWORD WINAPI InstallNow(LPVOID) {
    SpoofConfig cfg = LoadConfigBesideModule(g_self);
    InstallHooks(cfg);
    return 1;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpvReserved) {
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        g_self = hModule;
        DisableThreadLibraryCalls(hModule);
        break;
    case DLL_PROCESS_DETACH:
        // lpvReserved != NULL => processo terminando: NAO desinstalar (chamar
        // MH_Uninitialize sob o loader lock no shutdown trava o processo). O SO
        // descarta o patch junto com o processo. Desinstala so em FreeLibrary.
        if (lpvReserved == nullptr) UninstallHooks();
        break;
    }
    return TRUE;
}
