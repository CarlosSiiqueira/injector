# Injetor de HWID spoof para processos nativos x86 (Opção B)

Injeta os hooks de HWID em processos **nativos x86** que você escolher (por
nome, várias instâncias), **sem recompilar** o alvo. Para testar lógica de
fingerprint que roda espalhada por vários processos. É ferramenta de **teste do
seu próprio software**, contida e efêmera — não é evasão nem spoof system-wide.

Ver o desenho em
[`../docs/superpowers/specs/2026-12-20-hwid-spoof-injetor-nativo-design.md`](../docs/superpowers/specs/2026-12-20-hwid-spoof-injetor-nativo-design.md).

## Componentes

- **`native/`** — `HwidSpoofNative.dll` (C++ x86, via MinHook). Hooka 4 APIs no
  processo em que é carregada: `GetSystemFirmwareTable` (UUID SMBIOS),
  `DeviceIoControl` (serial de disco via IOCTL), `GetAdaptersAddresses` (MACs) e
  `IWbemClassObject::Get` (serial via WMI). Lê `hwidspoof.cfg` ao lado da DLL.
- **`injector/`** — `hwidspoof-inject.exe` (C# x86). Dois modos:
  - `launch` — cria o alvo suspenso, injeta, libera (hook ativo antes da 1ª leitura).
  - `watch`  — injeta em instâncias dos nomes-alvo já rodando e nas novas.
- **`testtarget/`** — alvo de teste nativo x86 que lê as 4 fontes.
- **`native/third_party/minhook/`** — MinHook vendorizado (BSD-2).

## Pré-requisitos

- Windows x64 (os alvos rodam como x86/WOW64). Alvos **x86 apenas**.
- MSVC Build Tools (para compilar a DLL e o alvo).
- .NET 8 SDK (para compilar/publicar o injetor).
- **Rodar como administrador** para injetar em processos de terceiros e para o
  modo `watch` por eventos WMI. Sem admin, `watch` cai para **polling** (um
  pequeno atraso ao pegar novos); `launch` de um alvo próprio dispensa admin.

## Build

```bat
rem DLL de hook (saida em native\bin\HwidSpoofNative.dll)
inject\native\build.cmd

rem alvo de teste (saida em testtarget\bin\testtarget.exe)
inject\testtarget\build.cmd
```

```sh
# injetor x86 self-contained (exe 32-bit com runtime embutido)
dotnet publish inject/injector/HwidSpoofInject.csproj -c Release -r win-x86 --self-contained true
# saida: inject/injector/bin/Release/net8.0-windows/win-x86/publish/hwidspoof-inject.exe
```

## Uso

1. Copie `hwidspoof.cfg.sample` para o lado da DLL como `hwidspoof.cfg` e ajuste
   `targets`, `mode`, `sources` e (opcional) `fixed.*`.
2. Rode o injetor:

```bat
rem lanca o alvo ja com hook (ideal para leitura precoce de HWID)
hwidspoof-inject.exe launch --dll <...>\HwidSpoofNative.dll <...>\MeuApp.exe [args]

rem vigia e injeta em instancias dos nomes-alvo (atuais e novas)
hwidspoof-inject.exe watch  --dll <...>\HwidSpoofNative.dll
```

## Verificado (nesta máquina)

- `launch`: as 4 fontes falsas desde a 1ª leitura; **duas instâncias** com
  `mode=Fixed` veem a **mesma identidade** (UUID/serial/MAC/WMI).
- `watch`: injeção em instância já rodando **e** em instância nova (via polling,
  sem admin) — leitura 1 real, seguintes falsas em todas as fontes.
- Correlação IOCTL×WMI: com `includeWmi`/`sources` cobrindo os dois, o serial
  bate nas duas fontes.
- Alvos saem **limpos** (a DLL não desinstala no término do processo).

## Limites

- Só processos **x86**. Alvos x64 exigiriam uma build x64 da DLL e do injetor.
- O hook de WMI cobre o caminho cliente `IWbemClassObject::Get` deste processo;
  para mantê-lo válido no `launch` precoce, o módulo de proxy do WMI é fixado (PIN).
- `watch` por eventos WMI precisa de admin; sem admin usa polling (pode perder
  um processo muito curto que leia HWID e morra entre duas varreduras — nesse
  caso use `launch`).
- Não cobre spoof de kernel nem leitura de HWID feita por um processo não-alvo.
