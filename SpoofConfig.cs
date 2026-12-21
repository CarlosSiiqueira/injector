using System.Security.Cryptography;
using System.Text;

namespace HwidSpoofHarness;

/// <summary>
/// Modos de falsificacao. O alvo principal do estudo e o PerCall:
/// um spoofer que sorteia um valor novo a cada consulta se denuncia
/// na segunda leitura. Os demais modos existem para exercitar o resto
/// das regras de deteccao sem falso positivo.
/// </summary>
public enum SpoofMode
{
    /// <summary>Controle: sempre o mesmo valor. NAO deve disparar nada.</summary>
    Fixed,

    /// <summary>Sorteia um valor novo a cada consulta. &lt;-- alvo principal.</summary>
    PerCall,

    /// <summary>Sorteia uma vez na carga do processo; estavel dentro dele.</summary>
    PerProcess,

    /// <summary>Valor estavel, porem diferente por fonte (quebra a correlacao entre caminhos de leitura).</summary>
    Divergent,

    /// <summary>Formato invalido de proposito (ex.: UUID zerado).</summary>
    InvalidFormat,
}

/// <summary>
/// Fonte unica dos valores falsos. Centralizar aqui garante que todos
/// os hooks respeitem o mesmo modo.
/// </summary>
public static class SpoofConfig
{
    public static SpoofMode Mode { get; set; } = SpoofMode.PerCall;

    // Valores estaveis para os modos Fixed / PerProcess.
    private static readonly Guid FixedUuid = new("11111111-1111-1111-1111-111111111111");
    private static readonly Guid PerProcessUuid = Guid.NewGuid();

    /// <summary>
    /// Devolve o UUID de sistema a ser injetado. 'source' identifica o
    /// caminho de leitura (ex.: "smbios") e so importa no modo Divergent.
    /// </summary>
    public static Guid NextSystemUuid(string source) => Mode switch
    {
        SpoofMode.Fixed => FixedUuid,
        SpoofMode.PerProcess => PerProcessUuid,
        SpoofMode.PerCall => Guid.NewGuid(),
        SpoofMode.Divergent => DeterministicFromSource(source),
        SpoofMode.InvalidFormat => Guid.Empty, // UUID zerado = invalido
        _ => FixedUuid,
    };

    // Cada 'source' recebe um UUID estavel, mas distinto dos demais.
    private static Guid DeterministicFromSource(string source)
    {
        byte[] hash = MD5.HashData(Encoding.UTF8.GetBytes("divergent:" + source));
        return new Guid(hash); // MD5 = 16 bytes, exatamente o tamanho de um Guid
    }

    public static SpoofMode ParseMode(string? value) =>
        Enum.TryParse<SpoofMode>(value, ignoreCase: true, out var m) ? m : SpoofMode.PerCall;

    // ---- Serial de disco -------------------------------------------------
    // Gerado com o MESMO tamanho do serial original, para reescrever no lugar
    // sem deslocar o buffer do descritor.

    private static readonly char[] HexChars = "0123456789ABCDEF".ToCharArray();
    private static string? _perProcessDisk; // estavel no processo (modo PerProcess)

    public static string NextDiskSerial(string source, int length)
    {
        if (length <= 0) length = 1;
        return Mode switch
        {
            SpoofMode.Fixed => Repeat("FIXEDDISK0", length),
            SpoofMode.PerProcess => _perProcessDisk ??= RandomHex(length),
            SpoofMode.PerCall => RandomHex(length),
            SpoofMode.Divergent => DeterministicSerial(source, length),
            SpoofMode.InvalidFormat => new string('0', length), // serial todo-zero = invalido
            _ => Repeat("FIXEDDISK0", length),
        };
    }

    private static string RandomHex(int length)
    {
        var c = new char[length];
        for (int i = 0; i < length; i++) c[i] = HexChars[Random.Shared.Next(16)];
        return new string(c);
    }

    private static string DeterministicSerial(string source, int length)
    {
        byte[] hash = MD5.HashData(Encoding.UTF8.GetBytes("divergent-disk:" + source));
        var c = new char[length];
        for (int i = 0; i < length; i++) c[i] = HexChars[hash[i % hash.Length] & 0x0F];
        return new string(c);
    }

    private static string Repeat(string seed, int length)
    {
        var c = new char[length];
        for (int i = 0; i < length; i++) c[i] = seed[i % seed.Length];
        return new string(c);
    }

    // ---- MAC (6 bytes) ---------------------------------------------------

    private static byte[]? _perProcessMac;

    public static byte[] NextMac(string source) => Mode switch
    {
        SpoofMode.Fixed => new byte[] { 0x02, 0x11, 0x11, 0x11, 0x11, 0x11 },
        SpoofMode.PerProcess => _perProcessMac ??= RandomMac(),
        SpoofMode.PerCall => RandomMac(),
        SpoofMode.Divergent => DeterministicMac(source),
        SpoofMode.InvalidFormat => new byte[6], // 00:00:00:00:00:00 = degenerado
        _ => new byte[] { 0x02, 0x11, 0x11, 0x11, 0x11, 0x11 },
    };

    private static byte[] RandomMac()
    {
        var m = new byte[6];
        Random.Shared.NextBytes(m);
        m[0] = (byte)((m[0] & 0xFC) | 0x02); // unicast + localmente administrado
        return m;
    }

    private static byte[] DeterministicMac(string source)
    {
        byte[] hash = MD5.HashData(Encoding.UTF8.GetBytes("divergent-mac:" + source));
        var m = new byte[6];
        Array.Copy(hash, m, 6);
        m[0] = (byte)((m[0] & 0xFC) | 0x02);
        return m;
    }
}
