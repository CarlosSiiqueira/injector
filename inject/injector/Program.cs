using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;

namespace HwidSpoofInject;

// Orquestrador x86: injeta HwidSpoofNative.dll em processos nativos x86 alvo.
//   hwidspoof-inject launch --dll <dll> <exe> [args...]
//   hwidspoof-inject watch  --dll <dll> [--config <cfg>]
// Nomes-alvo vem do arquivo de config (mesmo lido pela DLL): chave 'targets'.
internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length == 0) { Usage(); return 1; }

        string cmd = args[0].ToLowerInvariant();
        string? dll = GetOpt(args, "--dll");
        string? cfg = GetOpt(args, "--config");

        if (dll is null) { Console.Error.WriteLine("Faltou --dll <caminho da HwidSpoofNative.dll>."); return 1; }
        dll = Path.GetFullPath(dll);
        if (!File.Exists(dll)) { Console.Error.WriteLine($"DLL nao encontrada: {dll}"); return 1; }
        cfg ??= Path.Combine(Path.GetDirectoryName(dll)!, "hwidspoof.cfg");

        switch (cmd)
        {
            case "launch":
            {
                // tudo depois do exe sao args do alvo
                int exeIdx = IndexOfExe(args);
                if (exeIdx < 0) { Console.Error.WriteLine("launch precisa de <exe>."); return 1; }
                string exe = args[exeIdx];
                string targetArgs = string.Join(' ', args.Skip(exeIdx + 1));
                return Launch(exe, targetArgs, dll);
            }
            case "watch":
            {
                var targets = ReadTargets(cfg);
                if (targets.Count == 0) { Console.Error.WriteLine($"Nenhum 'targets=' em {cfg}."); return 1; }
                return Watch(targets, dll);
            }
            default:
                Usage(); return 1;
        }
    }

    // ---- launch: CREATE_SUSPENDED -> injeta -> resume ---------------------
    private static int Launch(string exe, string argline, string dll)
    {
        var si = new STARTUPINFO(); si.cb = Marshal.SizeOf<STARTUPINFO>();
        string cmdline = $"\"{exe}\" {argline}".Trim();
        if (!CreateProcess(null, cmdline, IntPtr.Zero, IntPtr.Zero, false,
                CREATE_SUSPENDED, IntPtr.Zero, null, ref si, out var pi))
        {
            Console.Error.WriteLine($"CreateProcess falhou: {Marshal.GetLastWin32Error()}");
            return 1;
        }
        Console.WriteLine($"[launch] pid {pi.dwProcessId} criado suspenso; injetando...");
        bool ok = Inject((int)pi.dwProcessId, dll, out string err);
        if (!ok) Console.Error.WriteLine($"[launch] injecao falhou: {err}");
        else Console.WriteLine("[launch] injetado; liberando.");
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return ok ? 0 : 1;
    }

    // ---- watch: eventos de criacao + varredura inicial --------------------
    private static int Watch(HashSet<string> targets, string dll)
    {
        var injected = new HashSet<int>();
        Console.WriteLine($"[watch] alvos: {string.Join(", ", targets)}");
        Console.WriteLine("[watch] Ctrl+C para sair.\n");

        // 1) ja em execucao
        foreach (var p in Process.GetProcesses())
        {
            try { if (targets.Contains(p.ProcessName + ".exe") || targets.Contains(p.ProcessName))
                    TryInject(p.Id, dll, injected); }
            catch { }
        }

        // 2) novas instancias. Preferir eventos WMI (quase instantaneo), mas
        // Win32_ProcessStartTrace exige admin; se negar, cair para polling
        // (sem admin), que custa um pouco de latencia.
        ManagementEventWatcher? watcher = null;
        try
        {
            watcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
            watcher.EventArrived += (_, e) =>
            {
                try
                {
                    string name = (string)e.NewEvent["ProcessName"];
                    int pid = Convert.ToInt32(e.NewEvent["ProcessID"]);
                    if (targets.Contains(name) || targets.Contains(Path.GetFileNameWithoutExtension(name)))
                        TryInject(pid, dll, injected);
                }
                catch (Exception ex) { Console.Error.WriteLine($"[watch] evento: {ex.Message}"); }
            };
            watcher.Start();
            Console.WriteLine("[watch] modo: eventos WMI (instantaneo).");
            Thread.Sleep(Timeout.Infinite);
        }
        catch (ManagementException)
        {
            Console.WriteLine("[watch] eventos WMI negados (rode como admin p/ instantaneo); usando polling.");
            watcher?.Dispose();
            PollLoop(targets, dll, injected);
        }
        return 0;
    }

    // Fallback sem admin: varre a lista de processos periodicamente.
    private static void PollLoop(HashSet<string> targets, string dll, HashSet<int> injected)
    {
        while (true)
        {
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    lock (injected) { if (injected.Contains(p.Id)) continue; }
                    if (targets.Contains(p.ProcessName + ".exe") || targets.Contains(p.ProcessName))
                        TryInject(p.Id, dll, injected);
                }
                catch { }
            }
            Thread.Sleep(300);
        }
    }

    private static void TryInject(int pid, string dll, HashSet<int> injected)
    {
        lock (injected)
        {
            if (!injected.Add(pid)) return; // dedup
        }
        // pequena espera/retentativa: processo recem-criado pode ainda estar no loader
        for (int attempt = 1; attempt <= 3; attempt++)
        {
            if (Inject(pid, dll, out string err))
            {
                Console.WriteLine($"[watch] injetado em pid {pid}.");
                return;
            }
            if (attempt == 3) Console.Error.WriteLine($"[watch] pid {pid}: {err}");
            else Thread.Sleep(80);
        }
    }

    // ---- injecao propriamente dita ----------------------------------------
    private static bool Inject(int pid, string dllPath, out string err)
    {
        err = "";
        IntPtr hProc = OpenProcess(PROCESS_ALL_ACCESS, false, pid);
        if (hProc == IntPtr.Zero) { err = $"OpenProcess: {Marshal.GetLastWin32Error()}"; return false; }
        try
        {
            if (!IsTargetX86(hProc, out string bitErr)) { err = bitErr; return false; }

            byte[] bytes = System.Text.Encoding.Unicode.GetBytes(dllPath + "\0");
            IntPtr remote = VirtualAllocEx(hProc, IntPtr.Zero, (uint)bytes.Length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (remote == IntPtr.Zero) { err = $"VirtualAllocEx: {Marshal.GetLastWin32Error()}"; return false; }

            if (!WriteProcessMemory(hProc, remote, bytes, (uint)bytes.Length, out _))
            { err = $"WriteProcessMemory: {Marshal.GetLastWin32Error()}"; return false; }

            IntPtr hK32 = GetModuleHandle("kernel32.dll");
            IntPtr loadLib = GetProcAddress(hK32, "LoadLibraryW");
            if (loadLib == IntPtr.Zero) { err = "LoadLibraryW nao resolvido"; return false; }

            IntPtr hThread = CreateRemoteThread(hProc, IntPtr.Zero, 0, loadLib, remote, 0, IntPtr.Zero);
            if (hThread == IntPtr.Zero) { err = $"CreateRemoteThread: {Marshal.GetLastWin32Error()}"; return false; }

            if (WaitForSingleObject(hThread, 5000) != 0) { CloseHandle(hThread); err = "LoadLibraryW no alvo nao retornou (timeout)"; return false; }
            GetExitCodeThread(hThread, out uint remoteBase); // em x86, HMODULE cabe em 32 bits
            CloseHandle(hThread);
            VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);

            if (remoteBase == 0) { err = "LoadLibraryW no alvo retornou 0 (DLL nao carregou)"; return false; }

            // Instala os hooks SINCRONAMENTE: resolve InstallNow pelo seu RVA
            // (identico no alvo) lido da tabela de exports do arquivo PE em disco
            // -- assim o injetor NUNCA mapeia/trava a DLL de hook -- e espera terminar.
            uint rva = Pe.ExportRva(dllPath, "InstallNow");
            if (rva == 0) { err = "InstallNow nao encontrada nos exports do PE"; return false; }
            IntPtr remoteInstall = (IntPtr)(remoteBase + rva);

            IntPtr hInstall = CreateRemoteThread(hProc, IntPtr.Zero, 0, remoteInstall, IntPtr.Zero, 0, IntPtr.Zero);
            if (hInstall == IntPtr.Zero) { err = $"CreateRemoteThread(InstallNow): {Marshal.GetLastWin32Error()}"; return false; }
            if (WaitForSingleObject(hInstall, 8000) != 0) { CloseHandle(hInstall); err = "InstallNow nao retornou (timeout)"; return false; }
            GetExitCodeThread(hInstall, out uint installRc);
            CloseHandle(hInstall);
            if (installRc == 0) { err = "InstallNow retornou 0"; return false; }
            return true;
        }
        finally { CloseHandle(hProc); }
    }

    private static bool IsTargetX86(IntPtr hProc, out string err)
    {
        err = "";
        if (!IsWow64Process(hProc, out bool wow64))
        { err = $"IsWow64Process: {Marshal.GetLastWin32Error()}"; return false; }
        // Em Windows x64, um processo x86 roda sob WOW64. Se nao for WOW64 aqui,
        // o alvo e x64 (ou e um SO x86) e este injetor x86 nao serve.
        if (!wow64)
        {
            // distingue "SO x86" (ok) de "alvo x64" (nao ok)
            if (Environment.Is64BitOperatingSystem) { err = "alvo nao e x86 (WOW64=false em SO x64)"; return false; }
        }
        return true;
    }

    // ---- config / args -----------------------------------------------------
    private static HashSet<string> ReadTargets(string cfg)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(cfg)) return set;
        foreach (var raw in File.ReadAllLines(cfg))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line[0] == '#' || line[0] == ';') continue;
            int eq = line.IndexOf('=');
            if (eq < 0) continue;
            if (!line[..eq].Trim().Equals("targets", StringComparison.OrdinalIgnoreCase)) continue;
            foreach (var t in line[(eq + 1)..].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                set.Add(t);
        }
        return set;
    }

    private static string? GetOpt(string[] args, string name)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i].Equals(name, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
        return null;
    }

    private static int IndexOfExe(string[] args)
    {
        // primeiro token depois de 'launch' que nao seja uma opcao conhecida nem valor dela
        for (int i = 1; i < args.Length; i++)
        {
            if (args[i] is "--dll" or "--config") { i++; continue; }
            return i;
        }
        return -1;
    }

    private static void Usage()
    {
        Console.WriteLine("Uso:");
        Console.WriteLine("  hwidspoof-inject launch --dll <HwidSpoofNative.dll> <exe> [args...]");
        Console.WriteLine("  hwidspoof-inject watch  --dll <HwidSpoofNative.dll> [--config <hwidspoof.cfg>]");
        Console.WriteLine();
        Console.WriteLine("Rode como administrador. Alvos x86 apenas.");
    }

    // ---- P/Invoke ----------------------------------------------------------
    private const uint PROCESS_ALL_ACCESS = 0x1F0FFF;
    private const uint CREATE_SUSPENDED = 0x4;
    private const uint MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000, MEM_RELEASE = 0x8000;
    private const uint PAGE_READWRITE = 0x4;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr, uint size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFreeEx(IntPtr h, IntPtr addr, uint size, uint type);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, uint size, out IntPtr written);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr GetModuleHandle(string name);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr GetProcAddress(IntPtr h, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr sa, uint stack, IntPtr start, IntPtr param, uint flags, IntPtr tid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeThread(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process(IntPtr h, out bool wow64);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ResumeThread(IntPtr hThread);

    [StructLayout(LayoutKind.Sequential)]
    private struct STARTUPINFO { public int cb; public IntPtr lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }
    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public uint dwProcessId, dwThreadId; }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcess(string? app, string? cmd, IntPtr pa, IntPtr ta, bool inherit,
        uint flags, IntPtr env, string? dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
}
