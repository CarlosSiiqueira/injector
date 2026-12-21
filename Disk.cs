using System.Runtime.InteropServices;
using System.Text;

namespace HwidSpoofHarness;

/// <summary>
/// Le o serial do disco via IOCTL_STORAGE_QUERY_PROPERTY. Este e o mesmo
/// caminho que DiskHook intercepta: com o hook ativo, o serial ja vem
/// falsificado. Nao exige privilegio de administrador (query de propriedade).
/// </summary>
public static class Disk
{
    public const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;

    private const uint StorageDeviceProperty = 0;
    private const uint PropertyStandardQuery = 0;
    private const uint FILE_SHARE_READ = 0x1;
    private const uint FILE_SHARE_WRITE = 0x2;
    private const uint OPEN_EXISTING = 3;

    [StructLayout(LayoutKind.Sequential)]
    private struct STORAGE_PROPERTY_QUERY
    {
        public uint PropertyId;
        public uint QueryType;
        public byte AdditionalParameters; // [1]
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes,
        uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        IntPtr hDevice, uint dwIoControlCode, IntPtr lpInBuffer, uint nInBufferSize,
        IntPtr lpOutBuffer, uint nOutBufferSize, out uint lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    /// <summary>Le o serial de \\.\PhysicalDriveN (passando pelo hook, se instalado).</summary>
    public static string? ReadSerial(int drive = 0)
    {
        IntPtr h = CreateFileW($@"\\.\PhysicalDrive{drive}", 0,
            FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) return null;

        try
        {
            var query = new STORAGE_PROPERTY_QUERY
            {
                PropertyId = StorageDeviceProperty,
                QueryType = PropertyStandardQuery,
            };

            IntPtr inBuf = Marshal.AllocHGlobal(Marshal.SizeOf<STORAGE_PROPERTY_QUERY>());
            const int outSize = 1024;
            IntPtr outBuf = Marshal.AllocHGlobal(outSize);
            try
            {
                Marshal.StructureToPtr(query, inBuf, false);
                for (int i = 0; i < outSize; i++) Marshal.WriteByte(outBuf, i, 0);

                bool ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY,
                    inBuf, (uint)Marshal.SizeOf<STORAGE_PROPERTY_QUERY>(),
                    outBuf, outSize, out _, IntPtr.Zero);
                if (!ok) return null;

                // STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset fica no byte 24.
                uint serialOffset = (uint)Marshal.ReadInt32(outBuf, 24);
                if (serialOffset == 0 || serialOffset >= outSize) return null;

                string? s = Marshal.PtrToStringAnsi(outBuf + (int)serialOffset);
                return string.IsNullOrWhiteSpace(s) ? s : s.Trim();
            }
            finally
            {
                Marshal.FreeHGlobal(inBuf);
                Marshal.FreeHGlobal(outBuf);
            }
        }
        finally
        {
            CloseHandle(h);
        }
    }
}
