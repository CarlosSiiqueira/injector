using System.Runtime.InteropServices;
using Reloaded.Hooks;
using Reloaded.Hooks.Definitions;
using Reloaded.Hooks.Definitions.X64;

namespace HwidSpoofHarness;

/// <summary>
/// Hook em modo usuario do WMI, do lado do CLIENTE (este processo).
///
/// O valor do WMI e produzido em outro processo (Wmiprvse.exe), mas chega ao
/// nosso processo por COM e e lido via IWbemClassObject::Get. Este hook
/// intercepta esse Get AQUI e, quando a propriedade pedida e "SerialNumber",
/// troca o BSTR pelo valor falso. Afeta apenas as consultas WMI DESTE
/// processo - nenhum outro, nenhum driver.
///
/// IWbemClassObject::Get nao e exportada: o endereco e obtido do vtable de um
/// objeto WMI vivo (bootstrap COM no Install). Get e o slot 4 do vtable
/// (0 QueryInterface, 1 AddRef, 2 Release, 3 GetQualifierSet, 4 Get).
/// </summary>
public static unsafe class WmiHook
{
    [Function(CallingConventions.Microsoft)]
    public delegate int WbemGetFn(IntPtr self, IntPtr wszName, int lFlags, IntPtr pVal, IntPtr pType, IntPtr plFlavor);

    private static IHook<WbemGetFn>? _hook;

    private const ushort VT_BSTR = 8;

    [DllImport("oleaut32.dll")] private static extern IntPtr SysAllocString([MarshalAs(UnmanagedType.LPWStr)] string s);
    [DllImport("oleaut32.dll")] private static extern void SysFreeString(IntPtr bstr);
    [DllImport("oleaut32.dll")] private static extern uint SysStringLen(IntPtr bstr);

    public static bool Install()
    {
        IntPtr getAddr = ResolveGetAddress();
        if (getAddr == IntPtr.Zero)
        {
            Console.WriteLine("[wmi-hook] nao foi possivel resolver IWbemClassObject::Get (hook WMI desativado).");
            return false;
        }
        _hook = ReloadedHooks.Instance.CreateHook<WbemGetFn>(Detour, (long)getAddr);
        _hook.Activate();
        return true;
    }

    private static int Detour(IntPtr self, IntPtr wszName, int lFlags, IntPtr pVal, IntPtr pType, IntPtr plFlavor)
    {
        int hr = _hook!.OriginalFunction(self, wszName, lFlags, pVal, pType, plFlavor);

        if (hr == 0 && wszName != IntPtr.Zero && pVal != IntPtr.Zero)
        {
            try
            {
                string? name = Marshal.PtrToStringUni(wszName);
                if (string.Equals(name, "SerialNumber", StringComparison.OrdinalIgnoreCase))
                {
                    ushort vt = unchecked((ushort)Marshal.ReadInt16(pVal, 0));
                    if (vt == VT_BSTR)
                    {
                        IntPtr oldB = Marshal.ReadIntPtr(pVal, 8); // VARIANT: dados em +8 (x64)
                        int len = oldB == IntPtr.Zero ? 16 : (int)SysStringLen(oldB);
                        if (len <= 0) len = 16;

                        string fake = SpoofConfig.NextDiskSerial("wmi", len);
                        IntPtr newB = SysAllocString(fake);
                        Marshal.WriteIntPtr(pVal, 8, newB);
                        if (oldB != IntPtr.Zero) SysFreeString(oldB);
                    }
                }
            }
            catch { /* em teste, nunca quebrar o alvo */ }
        }
        return hr;
    }

    // ---- Bootstrap COM: obtem um IWbemClassObject vivo e le o vtable ------

    private static readonly Guid CLSID_WbemLocator = new("4590f811-1d3a-11d0-891f-00aa004b2e24");
    private static readonly Guid IID_IWbemLocator = new("dc12a687-737f-11cf-884d-00aa004b2e24");

    private const int SLOT_ConnectServer = 3;  // IWbemLocator
    private const int SLOT_ExecQuery = 20;      // IWbemServices
    private const int SLOT_Next = 4;            // IEnumWbemClassObject
    private const int SLOT_Get = 4;             // IWbemClassObject

    [DllImport("ole32.dll")] private static extern int CoInitializeEx(IntPtr p, uint coInit);
    [DllImport("ole32.dll")] private static extern int CoCreateInstance(ref Guid clsid, IntPtr outer, uint ctx, ref Guid iid, out IntPtr ppv);
    [DllImport("ole32.dll")] private static extern int CoSetProxyBlanket(IntPtr pProxy, uint authnSvc, uint authzSvc, IntPtr spn, uint authnLevel, uint impLevel, IntPtr authInfo, uint caps);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int ConnectServerFn(IntPtr self, IntPtr res, IntPtr user, IntPtr pass, IntPtr locale, int flags, IntPtr authority, IntPtr ctx, out IntPtr ns);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int ExecQueryFn(IntPtr self, IntPtr lang, IntPtr query, int flags, IntPtr ctx, out IntPtr ppEnum);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int NextFn(IntPtr self, int timeout, uint count, out IntPtr apObjects, out uint returned);

    private static T Slot<T>(IntPtr obj, int index) where T : Delegate
    {
        IntPtr vtbl = Marshal.ReadIntPtr(obj);
        IntPtr fn = Marshal.ReadIntPtr(vtbl, index * IntPtr.Size);
        return Marshal.GetDelegateForFunctionPointer<T>(fn);
    }

    private static IntPtr ResolveGetAddress()
    {
        CoInitializeEx(IntPtr.Zero, 0 /* COINIT_MULTITHREADED */); // S_FALSE se ja inicializado: ok

        IntPtr locator = IntPtr.Zero, svc = IntPtr.Zero, en = IntPtr.Zero, obj = IntPtr.Zero;
        IntPtr bRes = IntPtr.Zero, bLang = IntPtr.Zero, bQuery = IntPtr.Zero;
        try
        {
            var clsid = CLSID_WbemLocator; var iid = IID_IWbemLocator;
            if (CoCreateInstance(ref clsid, IntPtr.Zero, 1 /* INPROC_SERVER */, ref iid, out locator) != 0 || locator == IntPtr.Zero)
                return IntPtr.Zero;

            bRes = Marshal.StringToBSTR(@"root\CIMV2");
            if (Slot<ConnectServerFn>(locator, SLOT_ConnectServer)(
                    locator, bRes, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero, out svc) != 0 || svc == IntPtr.Zero)
                return IntPtr.Zero;

            // RPC_C_AUTHN_WINNT=10, AUTHZ_NONE=0, AUTHN_LEVEL_CALL=3, IMP_LEVEL_IMPERSONATE=3
            CoSetProxyBlanket(svc, 10, 0, IntPtr.Zero, 3, 3, IntPtr.Zero, 0);

            bLang = Marshal.StringToBSTR("WQL");
            bQuery = Marshal.StringToBSTR("SELECT * FROM Win32_DiskDrive");
            // FORWARD_ONLY (0x20) | RETURN_IMMEDIATELY (0x10)
            if (Slot<ExecQueryFn>(svc, SLOT_ExecQuery)(svc, bLang, bQuery, 0x30, IntPtr.Zero, out en) != 0 || en == IntPtr.Zero)
                return IntPtr.Zero;

            if (Slot<NextFn>(en, SLOT_Next)(en, -1 /* WBEM_INFINITE */, 1, out obj, out uint got) != 0 || got < 1 || obj == IntPtr.Zero)
                return IntPtr.Zero;

            // vtable do IWbemClassObject -> slot Get
            IntPtr vtbl = Marshal.ReadIntPtr(obj);
            return Marshal.ReadIntPtr(vtbl, SLOT_Get * IntPtr.Size);
        }
        catch { return IntPtr.Zero; }
        finally
        {
            if (bRes != IntPtr.Zero) Marshal.FreeBSTR(bRes);
            if (bLang != IntPtr.Zero) Marshal.FreeBSTR(bLang);
            if (bQuery != IntPtr.Zero) Marshal.FreeBSTR(bQuery);
            if (obj != IntPtr.Zero) Marshal.Release(obj);
            if (en != IntPtr.Zero) Marshal.Release(en);
            if (svc != IntPtr.Zero) Marshal.Release(svc);
            if (locator != IntPtr.Zero) Marshal.Release(locator);
        }
    }

    public static void Uninstall()
    {
        _hook?.Disable();
        _hook = null;
    }
}
