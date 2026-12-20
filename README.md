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

- `SpoofConfig.cs`  - modos e geracao dos valores falsos.
- `SmbiosHook.cs`   - o hook de `GetSystemFirmwareTable` (reescreve o UUID).
- `Smbios.cs`       - leitura/parsing da tabela SMBIOS (caminho enganado).
- `Detector.cs`     - regras de deteccao (leitura repetida, formato).
- `Program.cs`      - instala o hook e roda o detector.

## Proximos passos

1. Disco: hook de `DeviceIoControl` (`IOCTL_STORAGE_QUERY_PROPERTY`).
2. MAC: hook de `GetAdaptersAddresses`.
3. Regra de correlacao entre fontes (pega `Divergent`).
4. Leitor em processo separado (pega `PerProcess`).
