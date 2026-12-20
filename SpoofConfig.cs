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
}
