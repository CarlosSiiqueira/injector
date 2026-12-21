namespace HwidSpoof;

/// <summary>
/// Fachada de UMA chamada para instalar/remover todos os hooks de HWID NESTE
/// processo. Pensada para o seu software em teste chamar no arranque, antes da
/// primeira leitura de identificadores de hardware:
///
/// <code>
///   using HwidSpoof;
///
///   // no Main/startup, antes da sua logica de fingerprint:
///   Spoofer.Install(SpoofMode.PerProcess, includeWmi: true);
///
///   // ... o seu codigo le o HWID pelas APIs normais e recebe valores falsos ...
///
///   Spoofer.Uninstall(); // opcional: os hooks somem com o processo de qualquer jeito
/// </code>
///
/// So afeta este processo (hook de modo usuario + copy-on-write das paginas de
/// DLL). Nao injeta em nenhum outro processo nem toca o sistema; processos
/// filhos nao herdam os hooks. Nao e thread-safe: chame Install/Uninstall de um
/// unico ponto do arranque/encerramento.
/// </summary>
public static class Spoofer
{
    private static bool _installed;

    /// <summary>Modo ativo (mesmo valor de <see cref="SpoofConfig.Mode"/>).</summary>
    public static SpoofMode Mode => SpoofConfig.Mode;

    /// <summary>true depois de <see cref="Install"/> e antes de <see cref="Uninstall"/>.</summary>
    public static bool IsInstalled => _installed;

    /// <summary>
    /// Instala os hooks de SMBIOS (UUID), disco via IOCTL (serial) e MAC. Com
    /// <paramref name="includeWmi"/> = true, instala tambem o caminho WMI
    /// (IWbemClassObject::Get) para cobrir o 2o caminho de leitura do serial de
    /// disco. Idempotente: chamadas repetidas enquanto ja instalado nao fazem nada.
    /// </summary>
    /// <param name="mode">Comportamento dos valores falsos (ver <see cref="SpoofMode"/>).</param>
    /// <param name="includeWmi">Tambem hookar o caminho WMI do serial de disco.</param>
    /// <returns>
    /// true se tudo pedido entrou. Retorna false apenas quando
    /// <paramref name="includeWmi"/> era true e o hook de WMI nao pode ser
    /// resolvido; os demais hooks ja estarao ativos nesse caso.
    /// </returns>
    public static bool Install(SpoofMode mode = SpoofMode.PerProcess, bool includeWmi = false)
    {
        if (_installed) return true;

        SpoofConfig.Mode = mode;
        SmbiosHook.Install();
        DiskHook.Install();
        NicHook.Install();

        bool wmiOk = true;
        if (includeWmi) wmiOk = WmiHook.Install();

        _installed = true;
        return wmiOk;
    }

    /// <summary>
    /// Remove todos os hooks (ordem inversa da instalacao). Seguro chamar mesmo
    /// que algum hook nunca tenha sido instalado; no-op se nada estiver instalado.
    /// </summary>
    public static void Uninstall()
    {
        if (!_installed) return;

        WmiHook.Uninstall();
        NicHook.Uninstall();
        DiskHook.Uninstall();
        SmbiosHook.Uninstall();

        _installed = false;
    }
}
