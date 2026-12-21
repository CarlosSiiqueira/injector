# Garantia de isolamento: o harness afeta SÓ o próprio processo

Este harness **não** é um spoofer de sistema. Os hooks vivem apenas dentro do
processo do harness, enquanto ele roda. Nenhum outro processo (o jogo, o
Windows, o WMI, qualquer outro) é tocado. Abaixo, a prova em três camadas:
o mecanismo, a ausência de qualquer API de alcance externo, e uma
demonstração empírica.

## 1. O mecanismo: hook in-process

Cada hook é instalado assim (exemplo de `SmbiosHook.cs`, método `Install`):

```csharp
IntPtr hModule = LoadLibrary("kernel32.dll");
IntPtr addr = GetProcAddress(hModule, "GetSystemFirmwareTable");
if (addr == IntPtr.Zero)
    throw new InvalidOperationException("GetSystemFirmwareTable nao encontrado.");

_hook = ReloadedHooks.Instance.CreateHook<GetSystemFirmwareTableFn>(Detour, (long)addr);
_hook.Activate();
```

Por que isso é, por construção, limitado a este processo:

- `LoadLibrary` + `GetProcAddress` resolvem o endereço da função **no módulo
  já carregado no espaço de endereço DESTE processo**. Não há referência a
  nenhum outro PID.
- `CreateHook(...).Activate()` da biblioteca **Reloaded.Hooks** aplica o
  *trampoline* reescrevendo os bytes da função **na memória deste processo**.
- O Windows mapeia as páginas de código das DLLs (kernel32, iphlpapi) em
  **copy-on-write**: ao escrever nelas, o SO cria uma **cópia privada para
  este processo**. Os demais processos continuam com as páginas originais,
  intactas.
- **Tempo de vida:** os hooks só existem enquanto este processo roda; são
  removidos no fim (`Uninstall`). Processos filhos **não herdam** o patch
  (recebem páginas de DLL limpas).

Os três hooks (`SmbiosHook.cs`, `DiskHook.cs`, `NicHook.cs`) usam exatamente
o mesmo padrão.

## 2. Ausência de qualquer API de alcance externo

Um spoofer *system-wide* precisaria de injeção em outros processos ou de um
driver de kernel. **Nada disso existe no código.** Busca no repositório:

```
$ grep -rniE "CreateRemoteThread|SetWindowsHookEx|NtMapViewOfSection|\
WriteProcessMemory|VirtualAllocEx|QueueUserAPC|NtLoadDriver|StartService|\
OpenProcess|CreateService" --include=*.cs .
>> NENHUMA ocorrencia (so hooking in-process).
```

Ou seja: sem `CreateRemoteThread`/`WriteProcessMemory` (injeção), sem
`SetWindowsHookEx` (hook global de janela), sem `NtLoadDriver`/`CreateService`
(driver de kernel). Não há `.sys` no projeto nem referência a um.

## 3. Demonstração empírica

Com o hook ativo no harness, **outro processo lê o valor real ao mesmo tempo**:

```
=== A) Dentro do harness (hook ativo, percall) -> serial FALSO, muda ===
  leitura 1: AD23575195709BA4
  leitura 2: 5C3EAE992DC2B5DD
  leitura 3: F0FEBA18FAB12DAA
  ...

=== B) OUTRO processo (PowerShell/WMI) -> serial REAL, intacto ===
  50026B768229095E
  50026B7783334EB1
```

O PowerShell roda em **outro processo** e enxerga o serial verdadeiro do
disco (`50026B...`), sem qualquer interferência do harness. Se o harness
hookasse o sistema inteiro, o PowerShell também veria o valor falso — não vê.

### Como reproduzir

```powershell
# Terminal 1 (processo do harness, com hook):
dotnet HwidSpoofHarness.dll percall

# Terminal 2 (outro processo, sem hook) — serial real, sempre o mesmo:
Get-CimInstance Win32_DiskDrive | Select-Object -ExpandProperty SerialNumber
```

## Arquivos a conferir

- `SmbiosHook.cs`, `DiskHook.cs`, `NicHook.cs` — os três `Install()` seguem o
  mesmo padrão in-process descrito acima.
- `Program.cs` — instala os hooks no arranque e os remove no fim; nenhum
  processo externo é iniciado ou alterado.
