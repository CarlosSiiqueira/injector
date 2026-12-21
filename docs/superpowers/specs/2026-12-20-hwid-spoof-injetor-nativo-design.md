# Design: injetor de HWID spoof para processos nativos (Opção B)

> Status: **implementado e verificado** (aprovado em 2026-12-20: "pode construir,
> dps ajustamos se necessario"). Código em [`../../../inject/`](../../../inject/).
> Data: 2026-12-20.
>
> **Desvios/decisões na implementação** (ajustáveis):
> - Config em `key=value` (`hwidspoof.cfg`), não JSON — evita dependência de JSON no C++.
> - Modo `Divergent` usa hash FNV-1a (não MD5) — sem dependência de crypto.
> - Injetor lê o RVA de `InstallNow` da tabela de exports do PE em disco (não via
>   `LoadLibrary`), para nunca mapear/travar a DLL de hook.
> - Instalação **síncrona**: o injetor chama `InstallNow` e espera, garantindo
>   hooks ativos antes de liberar (sem corrida no `launch`).
> - DLL **não** desinstala no término do processo (evita deadlock de loader-lock).
> - Hook de WMI **fixa (PIN)** o módulo de proxy para o endereço de `Get` seguir
>   válido no `launch` precoce.
> - `watch`: eventos WMI exigem admin; sem admin, cai para **polling** (sem admin).

## Intenção e porquê

O harness atual (`HwidSpoof`, Opção A) só falsifica HWID **dentro do próprio
processo** que referencia a lib. O Carlos precisa testar a lógica de
fingerprint dele, que roda **espalhada por vários processos nativos** — e quer
poder **definir uma lista de processos-alvo (por nome, inclusive vários de
mesmo nome)** e fazê-los enxergar um HWID falsificado, **sem recompilar** esses
binários. É ferramenta de **teste do software do próprio Carlos**, não evasão.

Como o alvo é **nativo (sem CLR)**, não dá para carregar o assembly .NET atual
nele. A solução é uma **DLL de hook nativa (C++)** injetada em cada alvo, mais
um **orquestrador** que descobre/lança os alvos e injeta a DLL.

## Metas

- Injetar os hooks de HWID em processos nativos **x86 (32 bits)** escolhidos
  pelo Carlos, por **nome** (casando múltiplas instâncias do mesmo nome).
- Cobrir as mesmas 4 fontes do harness: SMBIOS UUID
  (`GetSystemFirmwareTable`), serial de disco por IOCTL (`DeviceIoControl`),
  MACs (`GetAdaptersAddresses`) e serial por WMI (`IWbemClassObject::Get`).
- **Híbrido de timing:**
  - *Watcher:* pegar instâncias **novas** dos nomes-alvo conforme nascem
    (e as já em execução no momento em que o watcher sobe).
  - *Launcher:* para alvos que o próprio orquestrador inicia, **lançar
    suspenso → injetar → liberar**, garantindo o hook antes da 1ª leitura.
- Valores falsos e quais fontes hookar vêm de **config em arquivo**, sem
  recompilar.
- Mesmo comportamento observável do harness (valor estável por processo,
  por chamada, divergente, formato inválido).

## Não-metas

- Spoof **system-wide** permanente, driver de kernel, ou sobreviver a reboot.
- Anti-anti-cheat / anti-tamper / evasão de detecção de terceiros.
- Alvos x64 ou ARM (decidido: **apenas x86** neste momento).
- Injeção remota (outra máquina) ou em processos protegidos (PPL, anti-debug).

## Anti-metas (o que torna isto um fracasso mesmo "funcionando")

- Derrubar o processo-alvo. Os detours **nunca** lançam exceção para fora e
  sempre chamam a função original primeiro; falha de parsing é engolida.
- Afetar processos fora da lista de nomes do Carlos. O watcher só age sobre
  nomes configurados; nada de hook global.
- Virar uma ferramenta de evasão disfarçada. O escopo (teste do próprio
  software, contido, efêmero) fica documentado, como no `ISOLAMENTO.md`.

## Restrições

- **Bitness:** alvo x86 ⇒ **DLL de hook x86** e **injetor x86**. Um injetor
  x64 não resolve o endereço de `LoadLibraryW` no kernel32 de 32 bits do alvo
  de forma limpa; mantendo o injetor x86, o endereço de `LoadLibraryW` é o
  mesmo em todos os processos de 32 bits (WOW64).
- **Offsets dependentes de bitness** (os hooks atuais são x64; recalcular p/ x86):
  - `IP_ADAPTER_ADDRESSES`: ponteiros de 4 bytes ⇒ `Next`, `PhysicalAddress`
    e `PhysicalAddressLength` ficam em offsets diferentes do x64.
  - `VARIANT`: o ponteiro do BSTR é de **4 bytes** em offset +8 (x86), não 8.
  - `STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset` (+24) e o cabeçalho
    `RawSMBIOSData` não mudam.
- **Timing do watcher:** eventos de criação de processo chegam **depois** do
  início do processo. Alvo que lê HWID nos primeiros ms pode ler antes da
  injeção. Por isso o modo *launcher* (suspenso) existe para leitura precoce.
- **Privilégio:** injeção normalmente exige rodar **como administrador**;
  `SeDebugPrivilege` ajuda a abrir processos de outras sessões/contas.
- Toolchain: há MSVC BuildTools 2022 na máquina (compila a DLL x86). O .NET
  SDK 8 está em `C:\Users\Carlos Siqueira\.dotnet-sdk` (compila o injetor).

## Abordagens consideradas

1. **DLL nativa C++ + orquestrador (ESCOLHIDA).** DLL enxuta sem CLR, hooks
   via MinHook nas 4 APIs; orquestrador (watcher + launcher) injeta via
   `OpenProcess`→`VirtualAllocEx`→`WriteProcessMemory`→`CreateRemoteThread
   (LoadLibraryW)`. *Prós:* leve, robusto para muitos processos, funciona em
   qualquer processo nativo, timing controlável. *Contras:* reimplementar os
   detours em C++; sem reuso direto do C#.
2. **DLL shim que hospeda o CoreCLR e reusa os hooks C#.** *Prós:* reusa o
   código C#. *Contras:* carrega um runtime .NET inteiro em cada alvo nativo —
   pesado, lento por injeção, frágil em muitos processos/curtos, exige
   espalhar assemblies. **Rejeitada** por ser má escolha para "vigiar e injetar
   em vários".
3. IFEO-debugger / AppInit_DLLs / minifilter de kernel. **Rejeitadas:** mais
   invasivas, com efeito global, contra a ideia de teste contido.

Decisão do Carlos: **Abordagem 1**, alvos **x86**, timing **híbrido**.

## Arquitetura (como será construído)

Três componentes novos, num subdiretório próprio (ex.: `inject/`), sem mexer
na lib `HwidSpoof` nem no harness:

### 1. `HwidSpoofNative` — DLL de hook (C++ x86)

- `DllMain(DLL_PROCESS_ATTACH)`: dispara uma thread de bootstrap (não fazer
  trabalho pesado dentro do loader lock) que:
  1. Lê a config (ver abaixo) a partir do diretório da própria DLL.
  2. `MH_Initialize` + cria/habilita os hooks das fontes habilitadas.
- **Hooks (port 1:1 da lógica já escrita em C#, ajustada p/ x86):**
  - `kernel32!GetSystemFirmwareTable` → reescreve UUID do SMBIOS Type 1.
  - `kernel32!DeviceIoControl` → filtra `IOCTL_STORAGE_QUERY_PROPERTY`
    (`StorageDeviceProperty`) e reescreve o serial no descritor, no lugar.
  - `iphlpapi!GetAdaptersAddresses` → reescreve cada MAC de 6 bytes
    (offsets x86 de `IP_ADAPTER_ADDRESSES`).
  - WMI `IWbemClassObject::Get` (slot 4 do vtable, resolvido por bootstrap
    COM igual ao atual) → troca o BSTR de `SerialNumber` (ponteiro de 4 bytes).
- Regras de ouro: chamar original primeiro; nunca propagar exceção;
  filtrar cedo. `DLL_PROCESS_DETACH`: `MH_Uninitialize`.
- **Escolha (minha):** biblioteca de hook = **MinHook** (BSD-2, pequena,
  padrão de mercado para detour x86/x64 em modo usuário).

### 2. `hwidspoof-inject` — orquestrador (C# x86, console)

Reaproveita .NET (WMI e P/Invoke fáceis); é **x86** para casar o bitness do
alvo. Subcomandos:

- `watch`: assina `__InstanceCreationEvent` de `Win32_Process`
  (`ManagementEventWatcher`), mais uma varredura inicial dos já-rodando. Para
  cada processo cujo nome casa a config (e que seja x86), injeta a DLL se
  ainda não injetou (dedup por PID). Loga cada injeção.
- `launch <exe> [args]`: `CreateProcess(CREATE_SUSPENDED)` → injeta →
  `ResumeThread`. Cobre leitura precoce de HWID.
- Injeção: `OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory` (caminho da
  DLL em UTF-16) → `CreateRemoteThread` apontando para `kernel32!LoadLibraryW`
  → espera e checa o handle do módulo. Verificação de bitness do alvo via
  `IsWow64Process`.
- **Escolha (minha):** nomes-alvo e bitness-guard vêm da mesma config da DLL,
  para DLL e injetor concordarem.

### 3. Config — `hwidspoof.json` (ao lado da DLL)

- **Escolha (minha):** JSON lido pela DLL a partir do diretório dela
  (`GetModuleFileNameW` da própria DLL → irmão `hwidspoof.json`), e lido também
  pelo injetor. Campos:
  - `targets`: lista de nomes de processo (ex.: `["MeuApp.exe"]`).
  - `mode`: `Fixed | PerProcess | PerCall | Divergent | InvalidFormat`
    (mesma semântica do `SpoofMode` atual). **Padrão: `PerProcess`.**
  - `sources`: flags para ligar/desligar `smbios|disk|mac|wmi`
    (**padrão: todas ligadas**).
  - `fixedValues` (opcional): UUID/serial/MAC fixos para simular **uma
    máquina específica** nos modos `Fixed`/`PerProcess`.
  - `logPath` (opcional): arquivo onde a DLL registra o que falsificou (para
    conferência no teste).

### Verificação planejada

- Compilar DLL x86 (MSVC) e injetor x86 (.NET SDK): 0 erro.
- Alvo de teste nativo x86 mínimo (um `.exe` C++ que lê as 4 fontes em loop):
  - `launch` → valores falsos desde a 1ª leitura.
  - `watch` → abrir a mão N instâncias do alvo; todas passam a ler falso.
  - Dedup: não injeta 2x no mesmo PID.
  - Processo de nome fora da lista: continua lendo HWID real.
- Confirmar isolamento: um processo não-alvo ao lado lê o HWID real.

## Decisões que deixei como padrão (revisar quando voltar)

1. **Hook lib = MinHook.** Se preferir Microsoft Detours, troco.
2. **Injetor em C# x86** (vs tudo em C++). C# facilita WMI/eventos e P/Invoke;
   o alvo recebe só a DLL nativa, então a runtime do injetor não encosta nele.
3. **Config JSON ao lado da DLL** (vs variável de ambiente ou named pipe).
4. **Modo padrão `PerProcess`** com `fixedValues` opcional. Se o seu teste
   precisa simular **uma identidade de máquina específica e determinística**,
   é só preencher `fixedValues` — me diga se quer isso como padrão.
5. **`watch` filtra por bitness** e ignora não-x86 (evita falhas de injeção).
6. Rodar **como admin** assumido; documento o requisito.

## Questões que só você decide (pendentes)

- **(a) Identidade fixa?** Seu fingerprint precisa que todos os processos-alvo
  vejam **exatamente o mesmo HWID falso** (uma "máquina" simulada)? Se sim,
  `PerProcess` por processo **não** basta — precisa ser um valor fixo
  compartilhado via `fixedValues`. Isso muda o padrão.
- **(b) Quais das 4 fontes seu fingerprint realmente lê?** Se ele só usa,
  digamos, disco + MAC, eu posso focar nessas (menos superfície), embora o
  padrão seja hookar todas.
- **(c) Lista de nomes dos alvos** (para os testes e exemplos de config).

## O que fica a cargo do builder

- Detalhes de parsing SMBIOS/descritor idênticos aos já validados em C#.
- Offsets exatos de `IP_ADAPTER_ADDRESSES` x86 (confirmar em runtime no alvo).
- Robustez do `watch` (reconexão do WMI, corrida nascer-vs-abrir handle).
- Formato final do log de conferência.
