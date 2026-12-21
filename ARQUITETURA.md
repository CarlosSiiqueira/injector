# Arquitetura do HWID Spoof Harness

Documento de estudo. Explica o que cada peça faz, como os dados fluem, o
mecanismo de hook, as regras de detecção e os limites. Para a prova de
isolamento (processo único), ver `ISOLAMENTO.md`.

## 1. Em uma frase

Um **processo** que instala hooks nas APIs do Windows que leem identificadores
de hardware, devolve valores **falsos** por essas APIs e, no mesmo processo,
roda um **detector** que tenta pegar a falsificação. Serve para validar a
lógica de detecção com interceptação real, de forma contida e reproduzível.

## 2. Os dois papéis no mesmo processo

| Papel | Quem faz | O que faz |
|-------|----------|-----------|
| Spoofer (o "inimigo") | os `*Hook.cs` | intercepta a leitura e troca o valor |
| Detector (o "defensor") | `Detector.cs` + leitores | lê o HWID e aplica regras |

O detector lê **pelas mesmas APIs** que foram hookadas. Por isso ele recebe o
valor falso — exatamente como o código real de deteccao receberia.

## 3. Fluxo

```
  HwidSpoofHarness.exe  (UM processo)
  +-------------------------------------------------+
  | Program.cs (entrada)                            |
  |   le modo (+ flag 'wmi')                         |
  |   Install() dos hooks  --------+                 |
  |   Detector.Run()               |                 |
  +--------------------------------|-----------------+
                                   | patch in-process (copy-on-write)
        +--------------+-----------+-----------+-------------+
        v              v                       v             v
   SmbiosHook       DiskHook               NicHook       WmiHook
 GetSystemFirmware DeviceIoControl    GetAdaptersAddr  IWbemClassObject::Get
        |              |                       |             |
        | detour reescreve o valor (buffer / descritor / MAC / VARIANT)
        v              v                       v             v
   -----------------------------------------------------------------
        ^              ^                       ^             ^
        |              |                       |             |
    Smbios.cs       Disk.cs                 Nic.cs       WmiDisk.cs
   (le UUID)      (le serial IOCTL)        (le MACs)   (le serial WMI)
        ^              ^                       ^             ^
        +--------------+-----------+-----------+-------------+
                                   |  valores (ja falsificados)
                                   v
                              Detector.cs
            regras: leitura repetida | formato | correlacao de fontes
                                   |
                                   v
                      codigo de saida: 2 = sinalizou, 0 = limpo
```

## 4. Peça por peça

### Entrada
- **`Program.cs`** — ponto de entrada. Lê o modo (1o arg) e a flag `wmi`
  (2o arg). Chama `Install()` dos hooks no arranque, roda `Detector.Run()`,
  remove os hooks e devolve o código de saída (2/0). É o único lugar que
  "liga" tudo — e roda sempre no processo atual, sem alvo externo.

### Configuração dos valores falsos
- **`SpoofConfig.cs`** — fonte única dos valores falsos. Enum `SpoofMode`
  (Fixed, PerCall, PerProcess, Divergent, InvalidFormat) e geração por tipo:
  `NextSystemUuid`, `NextDiskSerial`, `NextMac`. Centralizar garante que todos
  os hooks respeitem o mesmo modo.

### Hooks (o spoofer) + leitores (o caminho enganado)
Cada fonte tem um par: o hook que falsifica e o leitor que consome.

| Fonte  | Hook (`Install`/`Detour`) | API interceptada            | Leitor      |
|--------|---------------------------|-----------------------------|-------------|
| SMBIOS | `SmbiosHook.cs`           | `GetSystemFirmwareTable`    | `Smbios.cs` |
| Disco  | `DiskHook.cs`             | `DeviceIoControl` (IOCTL)   | `Disk.cs`   |
| MAC    | `NicHook.cs`              | `GetAdaptersAddresses`      | `Nic.cs`    |
| WMI    | `WmiHook.cs`              | `IWbemClassObject::Get`     | `WmiDisk.cs`|

- Cada `Detour` chama **primeiro a função original** (para preencher o buffer
  real) e **depois** reescreve o campo-alvo no lugar. Nunca lança exceção para
  fora (em teste, não pode derrubar o alvo).
- `WmiHook` é o único que precisa **descobrir** o endereço da função: Get não é
  exportada, então ele faz um bootstrap COM (WbemLocator -> ExecQuery -> Next)
  para pegar um objeto vivo e ler o endereço de Get no vtable (slot 4).

### Detecção (o defensor)
- **`Detector.cs`** — três famílias de regra:
  1. **Leitura repetida:** lê N vezes; se mudar, é spoof por consulta (PerCall).
  2. **Formato:** valor degenerado (UUID zerado, serial/MAC todo igual).
  3. **Correlação de fontes:** o mesmo serial por IOCTL e por WMI tem de bater.

## 5. O mecanismo de hook (in-process)

- `Install()` resolve o endereço da função **no módulo já carregado neste
  processo** (`LoadLibrary` + `GetProcAddress`).
- `ReloadedHooks...CreateHook(Detour, addr).Activate()` reescreve os bytes da
  função para desviar ao `Detour`, **na memória deste processo**.
- As páginas de código de DLL são **copy-on-write**: a escrita cria uma cópia
  privada do processo; os demais continuam com a página original.
- Não há PID nem handle em lugar nenhum; para atingir outro processo seria
  preciso `OpenProcess` + handle, que não existem no build. (Ver `ISOLAMENTO.md`.)

## 6. Os modos (o que cada um simula)

| Modo            | Simula                                   | Detecção que exercita           |
|-----------------|------------------------------------------|---------------------------------|
| `Fixed`         | spoofer com valor fixo                   | controle (single-source não pega)|
| `PerCall`       | sorteia a cada consulta                  | leitura repetida                |
| `PerProcess`    | valor estável por processo               | só cai na correlação de fontes  |
| `Divergent`     | valor diferente por fonte                | correlação de fontes            |
| `InvalidFormat` | valor degenerado                         | regra de formato                |

## 7. A correlação de fontes e o ponto cego (o ponto alto)

```sh
dotnet run -- perprocess        # IOCTL falso, WMI real  -> DIVERGEM -> sinaliza
dotnet run -- perprocess wmi    # IOCTL e WMI falsos iguais -> concordam -> NAO sinaliza
dotnet run -- percall wmi       # mudam entre leituras -> ainda sinaliza
```

Conclusão honesta: a correlação **dentro do processo** pega o spoofer que
cobre só um caminho, mas um spoofer de modo usuário que cobre **todos** os
caminhos consumidos, com valor consistente, a derrota. A defesa robusta exige
uma fonte fora do alcance do processo: **correlação entre processos / no
servidor**, e integridade de kernel/atestação contra spoofer de kernel.

## 8. O que o harness NÃO cobre (escopo)

- Não testa anti-injeção / anti-tamper (outra camada).
- Não testa spoofer de **kernel** (driver) — isso se defende com integridade
  de kernel (HVCI/Secure Boot), atestação (TPM) e correlação no servidor.
- Não injeta em outro processo; valida a **lógica de regras**, não a resistência
  do processo a ser adulterado.
