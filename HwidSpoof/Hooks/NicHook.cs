using System.Runtime.InteropServices;
using Reloaded.Hooks;
using Reloaded.Hooks.Definitions;
using Reloaded.Hooks.Definitions.X64;

namespace HwidSpoof;

/// <summary>
/// Hook em modo usuario de GetAdaptersAddresses (iphlpapi). Depois que a
/// funcao original preenche a lista encadeada de adaptadores, percorre a
/// lista e reescreve o PhysicalAddress (MAC) de cada adaptador de 6 bytes,
/// conforme o modo de SpoofConfig. Afeta apenas ESTE processo.
/// </summary>
public static unsafe class NicHook
{
    [Function(CallingConventions.Microsoft)]
    public delegate uint GetAdaptersAddressesFn(
        uint family, uint flags, IntPtr reserved, IntPtr adapterAddresses, IntPtr sizePointer);

    private static IHook<GetAdaptersAddressesFn>? _hook;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr LoadLibrary(string name);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    public static void Install()
    {
        IntPtr addr = GetProcAddress(LoadLibrary("iphlpapi.dll"), "GetAdaptersAddresses");
        if (addr == IntPtr.Zero)
            throw new InvalidOperationException("GetAdaptersAddresses nao encontrado.");

        _hook = ReloadedHooks.Instance.CreateHook<GetAdaptersAddressesFn>(Detour, (long)addr);
        _hook.Activate();
    }

    private static uint Detour(uint family, uint flags, IntPtr reserved, IntPtr adapterAddresses, IntPtr sizePointer)
    {
        uint r = _hook!.OriginalFunction(family, flags, reserved, adapterAddresses, sizePointer);

        // ERROR_SUCCESS == 0, e so quando ha buffer preenchido.
        if (r == 0 && adapterAddresses != IntPtr.Zero)
        {
            try { RewriteMacs((byte*)adapterAddresses); }
            catch { /* em teste, falha de parsing nao pode quebrar o alvo */ }
        }
        return r;
    }

    private static void RewriteMacs(byte* head)
    {
        byte* p = head;
        int guard = 0;
        while (p != null && guard++ < 1024)
        {
            uint physLen = *(uint*)(p + Native.NicOffsetPhysLen);
            if (physLen == 6)
            {
                byte[] mac = SpoofConfig.NextMac("nic");
                for (int i = 0; i < 6; i++) p[Native.NicOffsetPhysAddr + i] = mac[i];
            }
            p = *(byte**)(p + Native.NicOffsetNext);
        }
    }

    public static void Uninstall()
    {
        _hook?.Disable();
        _hook = null;
    }
}
