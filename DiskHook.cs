using System.Runtime.InteropServices;
using Reloaded.Hooks;
using Reloaded.Hooks.Definitions;
using Reloaded.Hooks.Definitions.X64;

namespace HwidSpoofHarness;

/// <summary>
/// Hook em modo usuario de DeviceIoControl (kernel32). Para as consultas
/// IOCTL_STORAGE_QUERY_PROPERTY do tipo StorageDeviceProperty, reescreve o
/// serial dentro do STORAGE_DEVICE_DESCRIPTOR devolvido, no lugar (mesmo
/// tamanho), conforme o modo de SpoofConfig. Afeta apenas ESTE processo.
///
/// Nota: DeviceIoControl e chamada por muitos componentes; por isso o detour
/// filtra cedo pelo IOCTL e nunca lanca excecao para fora.
/// </summary>
public static unsafe class DiskHook
{
    [Function(CallingConventions.Microsoft)]
    public delegate int DeviceIoControlFn(
        IntPtr hDevice, uint ioControlCode, IntPtr inBuf, uint inSize,
        IntPtr outBuf, uint outSize, IntPtr bytesReturned, IntPtr overlapped);

    private static IHook<DeviceIoControlFn>? _hook;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr LoadLibrary(string name);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    public static void Install()
    {
        IntPtr addr = GetProcAddress(LoadLibrary("kernel32.dll"), "DeviceIoControl");
        if (addr == IntPtr.Zero)
            throw new InvalidOperationException("DeviceIoControl nao encontrado.");

        _hook = ReloadedHooks.Instance.CreateHook<DeviceIoControlFn>(Detour, (long)addr);
        _hook.Activate();
    }

    private static int Detour(IntPtr hDevice, uint ioctl, IntPtr inBuf, uint inSize,
                              IntPtr outBuf, uint outSize, IntPtr bytesReturned, IntPtr overlapped)
    {
        int ok = _hook!.OriginalFunction(hDevice, ioctl, inBuf, inSize,
                                         outBuf, outSize, bytesReturned, overlapped);

        if (ok != 0 && ioctl == Disk.IOCTL_STORAGE_QUERY_PROPERTY && outBuf != IntPtr.Zero && outSize >= 36)
        {
            try
            {
                // So a consulta StorageDeviceProperty (PropertyId == 0) nos interessa.
                if (inBuf != IntPtr.Zero && inSize >= 8 && *(uint*)inBuf != 0) return ok;
                RewriteSerial((byte*)outBuf, outSize);
            }
            catch { /* em teste, falha de parsing nao pode quebrar o alvo */ }
        }
        return ok;
    }

    private static void RewriteSerial(byte* outBuf, uint outSize)
    {
        uint serialOffset = *(uint*)(outBuf + 24); // STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset
        if (serialOffset == 0 || serialOffset >= outSize) return;

        byte* s = outBuf + serialOffset;
        int maxLen = (int)(outSize - serialOffset);

        int origLen = 0;
        while (origLen < maxLen && s[origLen] != 0) origLen++;
        if (origLen == 0) return;

        string fake = SpoofConfig.NextDiskSerial("ioctl", origLen);
        for (int i = 0; i < origLen; i++)
            s[i] = (byte)(i < fake.Length ? fake[i] : '0');
        // O NUL original em s[origLen] permanece; nao deslocamos nada.
    }

    public static void Uninstall()
    {
        _hook?.Disable();
        _hook = null;
    }
}
