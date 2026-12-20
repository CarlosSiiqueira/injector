using System.Runtime.InteropServices;

namespace HwidSpoofHarness;

/// <summary>
/// Leitura e parsing da tabela SMBIOS crua ('RSMB') via GetSystemFirmwareTable.
/// Esta e a MESMA API que SmbiosHook intercepta: quando o hook esta ativo,
/// qualquer chamada daqui ja recebe o valor falsificado. E assim que o
/// "detector" acaba enganado, exatamente como o codigo real seria.
/// </summary>
public static class Smbios
{
    public const uint ProviderRsmb = 0x52534D42; // 'R','S','M','B'

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetSystemFirmwareTable(
        uint firmwareTableProviderSignature,
        uint firmwareTableID,
        IntPtr pFirmwareTableBuffer,
        uint bufferSize);

    /// <summary>Le a tabela SMBIOS crua (passando pelo hook, se instalado).</summary>
    public static byte[] ReadRaw()
    {
        uint size = GetSystemFirmwareTable(ProviderRsmb, 0, IntPtr.Zero, 0);
        if (size == 0) return Array.Empty<byte>();

        IntPtr buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            uint written = GetSystemFirmwareTable(ProviderRsmb, 0, buffer, size);
            if (written == 0 || written > size) return Array.Empty<byte>();
            var data = new byte[written];
            Marshal.Copy(buffer, data, 0, (int)written);
            return data;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>
    /// Extrai o UUID do sistema (SMBIOS Type 1, offset 0x08, 16 bytes).
    /// Retorna null se a tabela nao contiver uma estrutura Type 1 valida.
    /// </summary>
    public static Guid? ReadSystemUuid()
    {
        byte[] raw = ReadRaw();
        if (raw.Length < 8) return null;

        // Cabecalho RawSMBIOSData: [4..7] = Length da tabela (DWORD LE).
        uint tableLen = BitConverter.ToUInt32(raw, 4);
        int start = 8;
        int end = (int)Math.Min((long)start + tableLen, raw.Length);

        int pos = start;
        while (pos + 4 <= end)
        {
            byte type = raw[pos];
            byte len = raw[pos + 1]; // tamanho da area formatada (inclui o header de 4 bytes)
            if (len < 4) break;
            if (type == 127) break; // End-of-table

            // Type 1 = System Information. UUID em +0x08, exige len >= 0x18.
            if (type == 1 && len >= 0x18 && pos + 0x08 + 16 <= end)
            {
                var uuid = new byte[16];
                Array.Copy(raw, pos + 0x08, uuid, 0, 16);
                return new Guid(uuid);
            }

            // Avanca: area formatada + string-set ate o duplo-nulo.
            int next = pos + len;
            while (next + 1 < end && !(raw[next] == 0 && raw[next + 1] == 0)) next++;
            next += 2;
            pos = next;
        }
        return null;
    }
}
