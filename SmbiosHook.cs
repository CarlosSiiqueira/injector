using System.Runtime.InteropServices;
using Reloaded.Hooks;
using Reloaded.Hooks.Definitions;
using Reloaded.Hooks.Definitions.X64;

namespace HwidSpoofHarness;

/// <summary>
/// Hook em modo usuario de GetSystemFirmwareTable (kernel32).
/// Chama a funcao original para preencher o buffer real e, em seguida,
/// reescreve o UUID do sistema (SMBIOS Type 1) no proprio buffer, conforme
/// o modo de SpoofConfig. Afeta apenas ESTE processo.
/// </summary>
public static unsafe class SmbiosHook
{
    // x64 => convencao Microsoft. Assinatura identica a GetSystemFirmwareTable.
    [Function(CallingConventions.Microsoft)]
    public delegate uint GetSystemFirmwareTableFn(
        uint firmwareTableProviderSignature,
        uint firmwareTableID,
        IntPtr pFirmwareTableBuffer,
        uint bufferSize);

    private static IHook<GetSystemFirmwareTableFn>? _hook;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr LoadLibrary(string name);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    public static void Install()
    {
        IntPtr hModule = LoadLibrary("kernel32.dll");
        IntPtr addr = GetProcAddress(hModule, "GetSystemFirmwareTable");
        if (addr == IntPtr.Zero)
            throw new InvalidOperationException("GetSystemFirmwareTable nao encontrado.");

        _hook = ReloadedHooks.Instance.CreateHook<GetSystemFirmwareTableFn>(Detour, (long)addr);
        _hook.Activate();
    }

    private static uint Detour(uint provider, uint id, IntPtr buffer, uint size)
    {
        // 1) deixa o Windows preencher o buffer com os dados reais.
        uint written = _hook!.OriginalFunction(provider, id, buffer, size);

        // 2) so mexemos na tabela SMBIOS crua, e nunca derrubamos o processo alvo.
        if (provider == Smbios.ProviderRsmb && buffer != IntPtr.Zero && written >= 8)
        {
            try { RewriteSystemUuid((byte*)buffer, written); }
            catch { /* em teste, falha de parsing nao pode quebrar o alvo */ }
        }
        return written;
    }

    private static void RewriteSystemUuid(byte* p, uint written)
    {
        uint tableLen = *(uint*)(p + 4);          // cabecalho RawSMBIOSData
        byte* table = p + 8;
        long end = Math.Min((long)written - 8, tableLen);

        long pos = 0;
        while (pos + 4 <= end)
        {
            byte type = table[pos];
            byte len = table[pos + 1];
            if (len < 4) break;
            if (type == 127) break;               // End-of-table

            if (type == 1 && len >= 0x18 && pos + 0x08 + 16 <= end)
            {
                Guid fake = SpoofConfig.NextSystemUuid("smbios");
                byte[] bytes = fake.ToByteArray();
                for (int i = 0; i < 16; i++)
                    table[pos + 0x08 + i] = bytes[i];
                return;                           // so existe um Type 1
            }

            long next = pos + len;                // pula area formatada...
            while (next + 1 < end && !(table[next] == 0 && table[next + 1] == 0)) next++;
            next += 2;                            // ...e o string-set (duplo-nulo)
            pos = next;
        }
    }

    public static void Uninstall()
    {
        _hook?.Disable();
        _hook = null;
    }
}
