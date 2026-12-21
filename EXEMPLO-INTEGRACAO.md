# Integrar o spoofer no seu app (Opção A)

A lib `HwidSpoof` instala os hooks de HWID **dentro do processo que a chama**.
Para testar a sua própria lógica de fingerprint/licenciamento, você referencia
a lib no seu app (ou num runner de teste) e chama `Spoofer.Install()` **no
arranque, antes da primeira leitura de hardware**. Nada é injetado em outro
processo; os hooks somem quando o processo termina.

> Pré-requisitos: processo **x64** e **.NET 8** (a lib é `net8.0-windows`).
> O hook reescreve funções nativas x64 em memória — bitness tem de bater.

## 1. Referenciar a lib

No `.csproj` do seu app:

```xml
<ItemGroup>
  <ProjectReference Include="..\hwid-spoof-harness\HwidSpoof\HwidSpoof.csproj" />
</ItemGroup>
```

Ou, se preferir empacotar, gere a DLL (`dotnet pack`/`dotnet build`) e
referencie `HwidSpoof.dll` mais o `Reloaded.Hooks.dll` que vai junto.

Garanta que o app é x64:

```xml
<PropertyGroup>
  <PlatformTarget>x64</PlatformTarget>
</PropertyGroup>
```

## 2. Chamar no startup

```csharp
using HwidSpoof;

public static class Program
{
    public static void Main()
    {
        // ANTES de qualquer leitura de HWID: instala os hooks neste processo.
        //   PerProcess  -> valor estável durante a execução (o caso realista).
        //   includeWmi  -> cobre também o caminho WMI do serial de disco.
        Spoofer.Install(SpoofMode.PerProcess, includeWmi: true);
        try
        {
            // A SUA lógica real roda aqui e lê o HWID pelas APIs normais
            // (GetSystemFirmwareTable, DeviceIoControl, GetAdaptersAddresses,
            //  WMI). Com os hooks ativos, ela recebe os valores falsos.
            var hwid = MinhaDeteccao.CalcularFingerprint();
            Console.WriteLine($"Fingerprint visto pelo app: {hwid}");
        }
        finally
        {
            Spoofer.Uninstall(); // opcional; os hooks morrem com o processo
        }
    }
}
```

## 3. Escolher o modo por cenário de teste

| Modo            | Para validar que a sua detecção...                         |
|-----------------|-------------------------------------------------------------|
| `Fixed`         | não dá falso-positivo com um HWID estável qualquer          |
| `PerProcess`    | aceita um HWID estável (caso realista de um spoofer de verdade) |
| `PerCall`       | pega valor que muda a cada leitura (lê 2x e compara)        |
| `Divergent`     | pega serial que diverge entre IOCTL e WMI (correlação)      |
| `InvalidFormat` | pega valor degenerado (UUID zerado, serial/MAC repetido)    |

Exemplo de teste de regressão:

```csharp
[Fact]
public void Detecta_valor_que_muda_a_cada_leitura()
{
    Spoofer.Install(SpoofMode.PerCall);
    try
    {
        var a = MinhaDeteccao.LerSerialDisco();
        var b = MinhaDeteccao.LerSerialDisco();
        Assert.NotEqual(a, b); // PerCall sorteia a cada chamada
    }
    finally { Spoofer.Uninstall(); }
}
```

## O que a lib cobre (e o que não)

- **Cobre:** SMBIOS UUID (`GetSystemFirmwareTable`), serial de disco por IOCTL
  (`DeviceIoControl`), MACs (`GetAdaptersAddresses`) e, com `includeWmi`, serial
  por WMI (`IWbemClassObject::Get`). Tudo **no processo chamador**.
- **Não cobre:** injeção em processo de terceiro, spoof de kernel (driver),
  nem leitura de HWID feita em outro processo (ex.: um `powershell` separado
  continua vendo o valor real). Para esses casos, ver a Opção B.
