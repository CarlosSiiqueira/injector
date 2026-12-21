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
        bool suspeito = false;
        suspeito |= CheckSystemUuid(reads);
        Console.WriteLine();
        suspeito |= CheckDiskSerial(reads);
        Console.WriteLine();
        suspeito |= CheckMac(reads);
        Console.WriteLine();
        suspeito |= CheckCrossSource();
        return suspeito;
    }

    // Correlacao entre fontes: o MESMO serial, lido por dois caminhos
    // (IOCTL e WMI), tem de bater. Um spoofer de modo usuario que cobriu
    // apenas o IOCTL deixa o WMI real -> divergencia -> suspeito.
    private static bool CheckCrossSource()
    {
        Console.WriteLine("[detector] correlacao de fontes: serial do disco IOCTL x WMI...");
        string? ioctl = Disk.ReadSerial(0);
        string? wmi = WmiDisk.ReadSerialOfDrive(0);
        Console.WriteLine($"  IOCTL: {ioctl ?? "(indisponivel)"}");
        Console.WriteLine($"  WMI  : {wmi ?? "(indisponivel)"}");

        if (string.IsNullOrEmpty(ioctl) || string.IsNullOrEmpty(wmi))
        {
            Console.WriteLine("  (uma das fontes indisponivel; regra inconclusiva)");
            return false;
        }
        if (!string.Equals(ioctl, wmi, StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine(">> DIVERGENCIA ENTRE FONTES: IOCTL != WMI -> spoof que cobriu so um caminho.");
            return true;
        }
        Console.WriteLine("  fontes concordam.");
        return false;
    }

    private static bool CheckMac(int reads)
    {
        Console.WriteLine($"[detector] MACs (GetAdaptersAddresses), {reads} leituras...");

        var assinaturas = new List<string>();
        var degenerados = new List<string>();
        for (int i = 0; i < reads; i++)
        {
            var macs = Nic.ReadMacs();
            macs.Sort(StringComparer.Ordinal);
            string assinatura = string.Join(",", macs);
            Console.WriteLine($"  leitura {i + 1}: {(macs.Count == 0 ? "(nenhum)" : assinatura)}");
            if (macs.Count == 0) continue;
            assinaturas.Add(assinatura);
            foreach (var m in macs)
            {
                var octetos = m.Split(':');
                if (octetos.Length > 0 && octetos.All(o => o == octetos[0])) degenerados.Add(m);
            }
        }
        if (assinaturas.Count == 0) { Console.WriteLine("  (nenhuma leitura valida)"); return false; }

        bool suspeito = false;
        if (!assinaturas.TrueForAll(a => a == assinaturas[0]))
        {
            Console.WriteLine(">> INCONSISTENCIA: MACs mudaram entre leituras -> spoof por consulta (PerCall).");
            suspeito = true;
        }
        if (degenerados.Count > 0)
        {
            Console.WriteLine($">> FORMATO INVALIDO: MAC degenerado ({degenerados[0]}) -> suspeito (InvalidFormat).");
            suspeito = true;
        }
        if (!suspeito) Console.WriteLine("  estavel e bem formado nesta sessao.");
        return suspeito;
    }

    private static bool CheckSystemUuid(int reads)
    {
        Console.WriteLine($"[detector] UUID do sistema (SMBIOS), {reads} leituras...");

        var valores = new List<Guid>();
        for (int i = 0; i < reads; i++)
        {
            Guid? uuid = Smbios.ReadSystemUuid();
            if (uuid is null) { Console.WriteLine($"  leitura {i + 1}: (sem Type 1 valido)"); continue; }
            Console.WriteLine($"  leitura {i + 1}: {uuid}");
            valores.Add(uuid.Value);
        }
        if (valores.Count == 0) { Console.WriteLine("  (nenhuma leitura valida)"); return false; }

        bool suspeito = false;
        if (!valores.TrueForAll(v => v == valores[0]))
        {
            Console.WriteLine(">> INCONSISTENCIA: UUID mudou entre leituras -> spoof por consulta (PerCall).");
            suspeito = true;
        }
        if (valores.Contains(Guid.Empty))
        {
            Console.WriteLine(">> FORMATO INVALIDO: UUID zerado -> suspeito (InvalidFormat).");
            suspeito = true;
        }
        if (!suspeito) Console.WriteLine("  estavel e bem formado nesta sessao.");
        return suspeito;
    }

    private static bool CheckDiskSerial(int reads)
    {
        Console.WriteLine($"[detector] serial do disco (IOCTL), {reads} leituras...");

        var valores = new List<string>();
        for (int i = 0; i < reads; i++)
        {
            string? serial = Disk.ReadSerial(0);
            if (string.IsNullOrEmpty(serial)) { Console.WriteLine($"  leitura {i + 1}: (sem serial)"); continue; }
            Console.WriteLine($"  leitura {i + 1}: {serial}");
            valores.Add(serial);
        }
        if (valores.Count == 0) { Console.WriteLine("  (nenhuma leitura valida)"); return false; }

        bool suspeito = false;
        if (!valores.TrueForAll(v => v == valores[0]))
        {
            Console.WriteLine(">> INCONSISTENCIA: serial mudou entre leituras -> spoof por consulta (PerCall).");
            suspeito = true;
        }
        // Formato invalido: serial vazio ou todo com o mesmo caractere (ex.: '0000...').
        string first = valores[0];
        if (first.Length > 0 && first.All(c => c == first[0]))
        {
            Console.WriteLine(">> FORMATO INVALIDO: serial degenerado -> suspeito (InvalidFormat).");
            suspeito = true;
        }
        if (!suspeito) Console.WriteLine("  estavel e bem formado nesta sessao " +
                                         "(correlacao entre fontes vem com o 2o caminho de leitura).");
        return suspeito;
    }
}
