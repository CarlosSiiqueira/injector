# HWID Spoof Harness (teste de deteccao)

Harness de **teste contido**, em **modo usuario**, para validar logica de
deteccao de spoofer de HWID. Ele intercepta de verdade uma API de leitura de
hardware do Windows (`GetSystemFirmwareTable`) **apenas dentro do proprio
processo** e devolve um UUID de sistema (SMBIOS Type 1) falsificado, conforme
o modo escolhido. Em seguida, um "detector" le o valor pela API normal (ja
enganada) e aplica as regras.

> Nao e uma ferramenta de evasao: afeta so este processo de teste, nunca o
> jogo nem o sistema. Serve para provar, com interceptacao real, que a
> deteccao pega as inconsistencias.

## Por que e um .exe, e nao uma DLL

Hook em modo usuario so vale **dentro do processo** onde foi instalado. Como
o processo de teste e quem roda a deteccao, o codigo do spoofer vive no
proprio executavel: ele instala o hook no arranque (`SmbiosHook.Install()`).
Uma DLL so seria necessaria para **injetar em um processo de terceiro** - que
e justamente o caso system-wide que NAO faz parte deste harness.

## Modos (`SpoofMode`)

| Modo            | Comportamento                                  | Qual regra exercita            |
|-----------------|------------------------------------------------|--------------------------------|
| `Fixed`         | sempre o mesmo valor                           | controle (nao deve disparar)   |
| `PerCall`       | sorteia a cada consulta                        | leitura repetida **(alvo)**    |
| `PerProcess`    | sorteia uma vez na carga                       | comparacao entre processos     |
| `Divergent`     | valor diferente por fonte                      | correlacao entre caminhos      |
| `InvalidFormat` | UUID zerado                                     | validacao de formato           |

## Rodar

Precisa do **SDK .NET 8** (nesta maquina so havia o runtime). Processo **x64**.

```sh
dotnet run -- percall        # alvo principal: deve sinalizar
dotnet run -- fixed          # controle: nao deve sinalizar
dotnet run -- invalidformat  # deve sinalizar
dotnet run -- off            # sem hook: linha de base real da maquina
```

Codigo de saida: `2` = sinalizado, `0` = limpo (util para regressao em CI).

## Arquivos

- `SpoofConfig.cs`  - modos e geracao dos valores falsos (UUID e serial).
- `SmbiosHook.cs`   - hook de `GetSystemFirmwareTable` (reescreve o UUID).
- `Smbios.cs`       - leitura/parsing da tabela SMBIOS (caminho enganado).
- `DiskHook.cs`     - hook de `DeviceIoControl` (reescreve o serial do disco).
- `Disk.cs`         - leitura do serial via IOCTL (caminho enganado).
- `NicHook.cs`      - hook de `GetAdaptersAddresses` (reescreve os MACs).
- `Nic.cs`          - leitura dos MACs (caminho enganado).
- `WmiHook.cs`      - hook de `IWbemClassObject::Get` (reescreve o serial via WMI).
- `WmiDisk.cs`      - leitura do serial por WMI (2o caminho).
- `Detector.cs`     - regras: leitura repetida, formato, correlacao de fontes.
- `Program.cs`      - instala os hooks e roda o detector.

## Fontes interceptadas

- [x] SMBIOS: UUID do sistema (`GetSystemFirmwareTable`).
- [x] Disco: serial (`DeviceIoControl` / `IOCTL_STORAGE_QUERY_PROPERTY`).
- [x] MAC: `GetAdaptersAddresses` (iphlpapi).
- [x] WMI: serial (`IWbemClassObject::Get`, lado cliente) -- gatilho `wmi`.

## Correlacao de fontes e o ponto cego

A regra de correlacao le o MESMO serial por dois caminhos (IOCTL e WMI) e
exige que concordem:

```sh
dotnet run -- perprocess        # IOCTL falso, WMI real  -> DIVERGEM -> sinaliza
dotnet run -- perprocess wmi    # IOCTL e WMI falsos iguais -> concordam -> NAO sinaliza
dotnet run -- percall wmi       # mudam entre leituras -> ainda sinaliza
```

Licao: um spoofer de modo usuario que cobre TODOS os caminhos consumidos
no processo, com valor consistente, derrota a correlacao feita dentro do
processo. A verificacao robusta precisa de uma fonte que o spoofer de modo
usuario nao alcanca de dentro de um processo so:

## Proximos passos

1. Leitor em PROCESSO SEPARADO (ou correlacao no servidor): compara o HWID
   entre processos/sessoes -> pega o spoofer que cobre tudo no processo alvo.
2. Regra de MAC duplicado entre adaptadores (anomalia do modo `Fixed`).
3. Segundo caminho tambem para SMBIOS e MAC (hoje a correlacao so cobre disco).
