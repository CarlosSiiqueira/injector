namespace HwidSpoofHarness;

/// <summary>
/// Lado "defensor": le o HWID pela API normal (que, com o hook ativo, ja vem
/// falsificada) e aplica as regras de deteccao. E aqui que a sua logica real
/// do servidor/cliente entraria. As duas regras abaixo sao as mais baratas:
///  - leitura repetida  -> pega o modo PerCall;
///  - formato invalido   -> pega UUID zerado/suspeito.
/// A correlacao entre fontes (modo Divergent) e a comparacao entre processos
/// (modo PerProcess) entram quando adicionarmos disco e MAC.
/// </summary>
public static class Detector
{
    public static bool Run(int reads = 5)
    {
        Console.WriteLine($"[detector] lendo o UUID do sistema {reads}x...");

        var valores = new List<Guid>();
        for (int i = 0; i < reads; i++)
        {
            Guid? uuid = Smbios.ReadSystemUuid();
            if (uuid is null)
            {
                Console.WriteLine($"  leitura {i + 1}: (sem Type 1 valido)");
                continue;
            }
            Console.WriteLine($"  leitura {i + 1}: {uuid}");
            valores.Add(uuid.Value);
        }

        if (valores.Count == 0)
        {
            Console.WriteLine("[detector] nenhuma leitura valida.");
            return false;
        }

        bool suspeito = false;

        // Regra 1: um hardware real devolve sempre o mesmo valor.
        bool estavel = valores.TrueForAll(v => v == valores[0]);
        if (!estavel)
        {
            Console.WriteLine(">> INCONSISTENCIA: o UUID mudou entre leituras -> spoof por consulta (PerCall).");
            suspeito = true;
        }

        // Regra 2: formato invalido.
        if (valores.Contains(Guid.Empty))
        {
            Console.WriteLine(">> FORMATO INVALIDO: UUID zerado -> suspeito (InvalidFormat).");
            suspeito = true;
        }

        if (!suspeito)
            Console.WriteLine("[detector] estavel e bem formado nesta sessao " +
                              "(nao prova ausencia de spoof PerProcess/Divergent).");

        return suspeito;
    }
}
