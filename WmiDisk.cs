using System.Management;

namespace HwidSpoofHarness;

/// <summary>
/// Le o serial do disco por WMI (Win32_DiskDrive). Este e um SEGUNDO caminho
/// de leitura, independente do IOCTL de Disk.cs. Enquanto nao houver hook de
/// WMI, este caminho devolve o valor REAL mesmo com os demais hooks ativos -
/// e e isso que permite a regra de correlacao entre fontes.
///
/// O valor chega ao nosso processo por COM e e lido via IWbemClassObject::Get;
/// um spoofer de modo usuario pode hookar esse Get (ver WmiHook.cs, estagio 2).
/// </summary>
public static class WmiDisk
{
    public static string? ReadSerialOfDrive(int index = 0)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT Index, SerialNumber FROM Win32_DiskDrive WHERE Index = {index}");
            foreach (ManagementObject mo in searcher.Get())
            {
                var s = mo["SerialNumber"] as string;
                return string.IsNullOrWhiteSpace(s) ? s : s.Trim();
            }
        }
        catch { /* WMI indisponivel: regra fica inconclusiva, nao falso-positivo */ }
        return null;
    }
}
