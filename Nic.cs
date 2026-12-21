using System.Runtime.InteropServices;

namespace HwidSpoofHarness;

/// <summary>
/// Le os enderecos MAC via GetAdaptersAddresses (iphlpapi). Mesmo caminho que
/// NicHook intercepta: com o hook ativo, os MACs ja vem falsificados.
///
/// Layout de IP_ADAPTER_ADDRESSES em x64 (campos usados aqui):
///   +8  Next (ponteiro para o proximo adaptador)
///   +80 PhysicalAddress[8]
///   +88 PhysicalAddressLength (ULONG)
/// </summary>
public static class Nic
{
    public const int OffsetNext = 8;
    public const int OffsetPhysAddr = 80;
    public const int OffsetPhysLen = 88;

    private const uint AF_UNSPEC = 0;
    private const uint ERROR_SUCCESS = 0;
    private const uint ERROR_BUFFER_OVERFLOW = 111;

    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint GetAdaptersAddresses(
        uint family, uint flags, IntPtr reserved, IntPtr adapterAddresses, ref uint sizePointer);

    public static List<string> ReadMacs()
    {
        var result = new List<string>();

        uint size = 0;
        uint r = GetAdaptersAddresses(AF_UNSPEC, 0, IntPtr.Zero, IntPtr.Zero, ref size);
        if (r != ERROR_BUFFER_OVERFLOW || size == 0) return result;

        IntPtr buf = Marshal.AllocHGlobal((int)size);
        try
        {
            r = GetAdaptersAddresses(AF_UNSPEC, 0, IntPtr.Zero, buf, ref size);
            if (r != ERROR_SUCCESS) return result;

            IntPtr p = buf;
            while (p != IntPtr.Zero)
            {
                uint physLen = (uint)Marshal.ReadInt32(p, OffsetPhysLen);
                if (physLen == 6)
                {
                    var mac = new byte[6];
                    Marshal.Copy(p + OffsetPhysAddr, mac, 0, 6);
                    result.Add(Format(mac));
                }
                p = Marshal.ReadIntPtr(p, OffsetNext);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
        return result;
    }

    public static string Format(byte[] mac) => string.Join(":", mac.Select(b => b.ToString("X2")));
}
