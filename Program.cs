using HwidSpoof;
using HwidSpoofHarness;

// Harness de TESTE contido: instala os hooks NESTE processo (via a lib
// HwidSpoof, exatamente como o seu app faria) e roda o detector.
// O modo vem do 1o argumento (ou da env HWID_SPOOF_MODE); default = PerCall.
//   dotnet run -- percall
//   dotnet run -- fixed
//   dotnet run -- divergent
//   dotnet run -- invalidformat
//   dotnet run -- off        (sem hook: linha de base real da maquina)

string? arg = args.Length > 0 ? args[0] : Environment.GetEnvironmentVariable("HWID_SPOOF_MODE");
bool hookOff = string.Equals(arg, "off", StringComparison.OrdinalIgnoreCase);
// 2o argumento "wmi" liga tambem o hook de WMI (spoofer que cobre os dois caminhos).
bool wmiHook = args.Any(a => string.Equals(a, "wmi", StringComparison.OrdinalIgnoreCase));

Console.WriteLine("=== HWID Spoof Harness (modo usuario, contido) ===");

if (hookOff)
{
    Console.WriteLine("[modo] OFF - sem hook, lendo o hardware real.\n");
}
else
{
    SpoofMode mode = SpoofConfig.ParseMode(arg);
    Console.WriteLine($"[modo] {mode}\n");
    bool wmiOk = Spoofer.Install(mode, includeWmi: wmiHook);
    Console.WriteLine("[hook] GetSystemFirmwareTable + DeviceIoControl + GetAdaptersAddresses interceptados.");
    if (wmiHook)
        Console.WriteLine(wmiOk ? "[hook] IWbemClassObject::Get (WMI) interceptado." : "[hook] WMI nao hookado.");
    Console.WriteLine();
}

bool suspeito = Detector.Run();

Console.WriteLine();
Console.WriteLine(suspeito
    ? "RESULTADO: deteccao SINALIZOU a maquina."
    : "RESULTADO: deteccao NAO sinalizou.");

if (!hookOff) Spoofer.Uninstall();

// Convencao: 2 = sinalizado, 0 = limpo. Util para CI/regressao.
return suspeito ? 2 : 0;
