using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using FileTime = System.Runtime.InteropServices.ComTypes.FILETIME;

namespace IMOwner;

internal sealed record LockScan(IReadOnlyList<LockHolder> Holders, IReadOnlyList<string> Warnings);

// StartTime is the UTC Windows FILETIME (100 ns intervals since January 1, 1601).
internal sealed record LockHolder(string Name, int Pid, long StartTime, string Detail, bool CanClose, bool CanTerminate);

internal static class Locks
{
    private const uint QueryProcess = 0x1000;
    private const uint TerminateProcessAccess = 0x0001;
    private const uint Synchronize = 0x100000;
    private const int ErrorMoreData = 234;
    private static readonly ConditionalWeakTable<LockHolder, string[]> ScannedTargets = new();
    private static readonly HashSet<string> ShellAndHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe", "sihost.exe", "ShellExperienceHost.exe", "ShellHost.exe", "StartMenuExperienceHost.exe",
        "SearchHost.exe", "SearchApp.exe", "TextInputHost.exe", "RuntimeBroker.exe", "ApplicationFrameHost.exe",
        "taskhostw.exe", "dllhost.exe", "svchost.exe", "services.exe", "csrss.exe", "winlogon.exe",
        "wininit.exe", "lsass.exe", "smss.exe", "dwm.exe", "fontdrvhost.exe", "ctfmon.exe",
        "conhost.exe", "OpenConsole.exe", "SecurityHealthSystray.exe"
    };

    private sealed class Candidate(int pid)
    {
        public int Pid { get; } = pid;
        public string? HandlePath;
        public bool DirectoryHandle;
        public long HandleSample;
        public long RmStart;
        public string? RmName;
        public string? Service;
        public int AppType;
    }

    // Bound the report when walking a tree containing many inaccessible entries.
    private sealed class Warnings
    {
        private readonly List<string> messages = [];
        private int skipped;
        public void Add(string message)
        {
            if (messages.Count < 24) messages.Add(message);
            else skipped++;
        }
        public IReadOnlyList<string> Finish()
        {
            if (skipped > 0) messages.Add($"另有 {skipped} 条扫描提示。");
            return messages;
        }
    }

    public static LockScan Scan(IReadOnlyList<string> paths, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        string[] selection = paths.ToArray();
        var warnings = new Warnings();
        var candidates = new Dictionary<int, Candidate>();
        var files = new List<string>();
        var pending = new Stack<string>(selection.Reverse());
        var visited = new HashSet<string>(StringComparer.Ordinal);
        var probeBuffer = new byte[512];
        int links = 0;
        while (pending.TryPop(out string? path))
        {
            token.ThrowIfCancellationRequested();
            try
            {
                path = FilePaths.FullPath(path);
                if (!visited.Add(path)) continue;
                var attributes = File.GetAttributes(path);
                if ((attributes & FileAttributes.ReparsePoint) != 0) { links++; continue; }
                bool directory = (attributes & FileAttributes.Directory) != 0;
                if (!directory && path.Length < 260 && !path.StartsWith(@"\\?\", StringComparison.Ordinal))
                {
                    files.Add(path);
                    continue;
                }
                // Restart Manager rejects long names even when the application is long-path aware.
                ReadHandleUsers(path, directory, candidates, ref probeBuffer, warnings);
                if (!directory) continue;
                foreach (string child in Directory.EnumerateFileSystemEntries(path))
                {
                    token.ThrowIfCancellationRequested();
                    pending.Push(child);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                warnings.Add($"{path} — {ex.Message}");
            }
        }
        if (links > 0) warnings.Add($"已跳过 {links} 个重解析点（例如符号链接或联接）。");

        ReadFileUsers(files, candidates, warnings, token, ref probeBuffer);
        var holders = new List<LockHolder>();
        var services = candidates.Count == 0 ? null : ActiveServicePids();
        foreach (Candidate item in candidates.Values)
        {
            token.ThrowIfCancellationRequested();
            using var handle = OpenProcess(QueryProcess, false, item.Pid);
            long created = GetCreated(handle);
            // Restart Manager supplies a creation time. The handle query supplies only a PID.
            if (created != 0 && item.RmStart != 0 && created != item.RmStart) continue;
            if (created != 0 && item.RmStart == 0 && created > item.HandleSample) continue;
            string? image = ImageName(handle);
            string name = !string.IsNullOrWhiteSpace(item.RmName) ? item.RmName : image ?? $"进程 {item.Pid}";
            string source = item.DirectoryHandle ? "目录占用" : "文件占用";
            if (item.HandlePath != null) source += $" · {item.HandlePath}";
            bool special = item.AppType is 3 or 4 or 1000 || !string.IsNullOrEmpty(item.Service);
            string? restriction = special ? "Windows 服务或系统组件" : Restriction(handle, item.Pid, image, services);
            bool ordinary = created != 0 && restriction is null;
            bool canClose = ordinary && MainWindow(item.Pid) != IntPtr.Zero;
            bool canTerminate = false;
            if (ordinary)
            {
                using var test = OpenProcess(QueryProcess | Synchronize | TerminateProcessAccess, false, item.Pid);
                canTerminate = GetCreated(test) == created;
            }
            string detail = restriction ?? (canClose ? "可请求正常关闭" : "没有可关闭的主窗口");
            if (!string.IsNullOrEmpty(item.Service)) detail += $" · {item.Service}";
            var holder = new LockHolder(name, item.Pid, created == 0 ? item.RmStart : created,
                $"{source} · {detail}", canClose, canTerminate);
            holders.Add(holder);
            if (canClose || canTerminate) ScannedTargets.Add(holder, selection);
        }
        holders.Sort((a, b) =>
        {
            int cmp = StringComparer.CurrentCultureIgnoreCase.Compare(a.Name, b.Name);
            return cmp != 0 ? cmp : a.Pid.CompareTo(b.Pid);
        });
        return new LockScan(holders, warnings.Finish());
    }

    private static Candidate GetCandidate(Dictionary<int, Candidate> items, int pid)
    {
        if (!items.TryGetValue(pid, out var item)) items.Add(pid, item = new Candidate(pid));
        return item;
    }

    private static void ReadHandleUsers(string path, bool directory, Dictionary<int, Candidate> candidates,
        ref byte[] buffer, Warnings warnings)
    {
        // FILE_FLAG_BACKUP_SEMANTICS opens a directory; the reparse flag avoids following the final link.
        string nativePath = path;
        if (path.Length >= 260 && !path.StartsWith(@"\\?\", StringComparison.Ordinal) && !path.StartsWith(@"\\.\", StringComparison.Ordinal))
            nativePath = path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path[2..] : @"\\?\" + path;
        using var handle = CreateFileW(nativePath, 0x80, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero,
            3, 0x02000000 | 0x00200000, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            warnings.Add($"无法检查句柄 {path} — {new Win32Exception(Marshal.GetLastWin32Error()).Message}");
            return;
        }
        while (true)
        {
            // FileProcessIdsUsingFileInformation (47) is available on supporting local file systems.
            long sampled = DateTime.UtcNow.ToFileTimeUtc();
            int status = NtQueryInformationFile(handle, out IoStatus io, buffer, buffer.Length, 47);
            if (status == 0 && io.Information >= sizeof(int))
            {
                int count = BitConverter.ToInt32(buffer);
                if (count >= 0 && count <= (int)((long)io.Information - IntPtr.Size) / IntPtr.Size
                    && count <= (buffer.Length - IntPtr.Size) / IntPtr.Size)
                {
                    for (int i = 0; i < count; i++)
                    {
                        int offset = IntPtr.Size * (i + 1);
                        long pid = IntPtr.Size == 8 ? BitConverter.ToInt64(buffer, offset) : BitConverter.ToUInt32(buffer, offset);
                        if (pid <= 0 || pid > int.MaxValue || pid == Environment.ProcessId) continue;
                        var entry = GetCandidate(candidates, (int)pid);
                        if (entry.HandlePath != null) continue;
                        entry.HandlePath = path;
                        entry.DirectoryHandle = directory;
                        entry.HandleSample = sampled;
                    }
                    return;
                }
                if (count == 0) return;
            }
            if ((uint)status is 0x80000005 or 0xc0000004 or 0xc0000023 && buffer.Length < 1024 * 1024)
            {
                Array.Resize(ref buffer, buffer.Length * 2);
                continue;
            }
            warnings.Add($"无法检查句柄 {path}（NTSTATUS 0x{status:X8}）。");
            return;
        }
    }

    private static void ReadFileUsers(List<string> files, Dictionary<int, Candidate> candidates, Warnings warnings,
        CancellationToken token, ref byte[] buffer)
    {
        if (files.Count == 0) return;
        var key = new StringBuilder(33);
        int code = RmStartSession(out uint session, 0, key);
        if (code != 0)
        {
            warnings.Add($"无法启动重启管理器，已改用句柄查询 — {new Win32Exception(code).Message}");
            ProbeFiles(files, candidates, warnings, token, ref buffer);
            return;
        }
        try
        {
            foreach (var batch in files.Chunk(512))
            {
                token.ThrowIfCancellationRequested();
                code = RmRegisterResources(session, (uint)batch.Length, batch, 0, IntPtr.Zero, 0, IntPtr.Zero);
                if (code != 0)
                {
                    warnings.Add($"已改用句柄检查 {batch.Length} 个文件（含 {batch[0]}）— {new Win32Exception(code).Message}");
                    ProbeFiles(batch, candidates, warnings, token, ref buffer);
                }
            }
            using var cancellation = token.Register(() => RmCancelCurrentTask(session));
            RmProcess[]? list = null;
            uint count = 0;
            while (true)
            {
                token.ThrowIfCancellationRequested();
                code = RmGetList(session, out uint needed, ref count, list, out uint reason);
                token.ThrowIfCancellationRequested();
                if (code == ErrorMoreData) { list = new RmProcess[needed]; count = needed; continue; }
                if (code != 0)
                {
                    warnings.Add($"重启管理器查询失败，已改用句柄查询 — {new Win32Exception(code).Message}");
                    ProbeFiles(files, candidates, warnings, token, ref buffer);
                    return;
                }
                if (reason != 0 && count == 0) warnings.Add($"Windows 报告了无法列出或关闭的占用（0x{reason:X}）。");
                for (int i = 0; i < count; i++)
                {
                    RmProcess process = list![i];
                    var item = GetCandidate(candidates, process.Pid);
                    item.RmStart = ((long)(uint)process.Created.dwHighDateTime << 32) | (uint)process.Created.dwLowDateTime;
                    item.RmName = process.Name;
                    item.AppType = process.Type;
                    item.Service = process.Service;
                }
                return;
            }
        }
        finally { RmEndSession(session); }
    }

    private static void ProbeFiles(IEnumerable<string> files, Dictionary<int, Candidate> candidates, Warnings warnings,
        CancellationToken token, ref byte[] buffer)
    {
        foreach (string path in files)
        {
            token.ThrowIfCancellationRequested();
            ReadHandleUsers(path, false, candidates, ref buffer, warnings);
        }
    }

    public static string RequestClose(LockHolder holder) => RequestClose(holder, CancellationToken.None);
    public static string RequestClose(LockHolder holder, CancellationToken token) => Release(holder, false, token);
    public static string Terminate(LockHolder holder) => Terminate(holder, CancellationToken.None);
    public static string Terminate(LockHolder holder, CancellationToken token) => Release(holder, true, token);

    private static string Release(LockHolder holder, bool terminate, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        string label = $"{holder.Name}（PID {holder.Pid}）";
        if (!(terminate ? holder.CanTerminate : holder.CanClose) || !ScannedTargets.TryGetValue(holder, out string[]? paths))
            return $"{label} 未获准执行此操作。";

        uint access = QueryProcess | (terminate ? Synchronize | TerminateProcessAccess : 0);
        // Keep this exact kernel process object alive throughout validation and the selected operation.
        using var process = OpenProcess(access, false, holder.Pid);
        if (holder.StartTime <= 0 || GetCreated(process) != holder.StartTime)
            return $"{label} 已退出、已更换或无法访问。";
        var current = Scan(paths, token).Holders.FirstOrDefault(x => x.Pid == holder.Pid && x.StartTime == holder.StartTime);
        if (current is null) return $"复查时未发现 {label} 占用所选项目。";
        if (!(terminate ? current.CanTerminate : current.CanClose) ||
            Restriction(process, holder.Pid, ImageName(process), ActiveServicePids()) is not null)
            return $"{label} 当前无法执行此操作。";
        token.ThrowIfCancellationRequested();
        if (!terminate)
        {
            IntPtr window = MainWindow(holder.Pid);
            if (window == IntPtr.Zero || !IsWindowEnabled(window)) return $"{label} 没有可关闭的主窗口，请检查应用对话框。";
            GetWindowThreadProcessId(window, out int owner);
            if (owner != holder.Pid || !PostMessageW(window, 0x0010, IntPtr.Zero, IntPtr.Zero))
                return $"未能向 {label} 发送关闭请求。";
            return $"已请求 {label} 正常关闭，请在应用中处理可能出现的保存提示。";
        }
        if (!TerminateProcess(process, 1)) return $"未能结束 {label} — {new Win32Exception(Marshal.GetLastWin32Error()).Message}";
        return WaitForSingleObject(process, 3000) == 0
            ? $"已结束 {label}。"
            : $"已向 {label} 发送结束请求，稍后请重新扫描。";
    }

    private static long GetCreated(SafeProcessHandle process) =>
        !process.IsInvalid && GetProcessTimes(process, out long created, out _, out _, out _) ? created : 0;

    private static string? ImageName(SafeProcessHandle handle)
    {
        if (handle.IsInvalid) return null;
        var image = new StringBuilder(32768);
        int size = image.Capacity;
        return QueryFullProcessImageNameW(handle, 0, image, ref size) ? Path.GetFileName(image.ToString()) : null;
    }

    private static IntPtr MainWindow(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.MainWindowHandle;
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception) { return IntPtr.Zero; }
    }

    private static string? Restriction(SafeProcessHandle handle, int pid, string? image, HashSet<int>? services)
    {
        if (pid == Environment.ProcessId) return "当前工具";
        if (pid <= 4 || services?.Contains(pid) == true || image != null && ShellAndHosts.Contains(image)) return "Windows 服务或系统组件";
        if (handle.IsInvalid || image == null || services == null) return "无法验证进程身份";
        GetWindowThreadProcessId(GetShellWindow(), out int shellPid);
        if (pid == shellPid) return "Windows 桌面外壳";
        if (!IsProcessCritical(handle, out bool critical) || critical ||
            !GetProcessInformation(handle, 7, out uint level, sizeof(uint)) || level != 0xfffffffe)
            return "系统关键进程、受保护进程或无法验证";
        if (!OpenProcessToken(handle, 0x0008, out var token)) return "无法验证进程账户";
        using (token)
        using (var self = Process.GetCurrentProcess())
        using (var user = WindowsIdentity.GetCurrent())
        {
            try
            {
                if (!GetTokenInformation(token, 12, out int session, sizeof(int), out _) || session == 0 || session != self.SessionId)
                    return "系统服务或其他登录会话";
                using var owner = new WindowsIdentity(token.DangerousGetHandle());
                if (owner.User is null || owner.User != user.User || owner.IsSystem || owner.IsAnonymous)
                    return "其他账户或系统账户";
                if (owner.Groups?.Contains(new SecurityIdentifier(WellKnownSidType.ServiceSid, null)) != false)
                    return "Windows 服务";
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or ArgumentException)
            {
                return "无法验证进程账户";
            }
        }
        return null;
    }

    private static HashSet<int>? ActiveServicePids()
    {
        IntPtr manager = OpenSCManagerW(null, null, 0x0004); // SC_MANAGER_ENUMERATE_SERVICE
        if (manager == IntPtr.Zero) return null;
        const int size = 256 * 1024;
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            var pids = new HashSet<int>();
            int resume = 0;
            do
            {
                bool complete = EnumServicesStatusExW(manager, 0, 0x30, 1, buffer, size, out _, out int count, ref resume, null);
                if (!complete && Marshal.GetLastWin32Error() != ErrorMoreData) return null;
                int stride = Marshal.SizeOf<ServiceEntry>();
                for (int i = 0; i < count; i++) pids.Add(Marshal.PtrToStructure<ServiceEntry>(IntPtr.Add(buffer, stride * i)).Pid);
                if (complete) break;
            } while (resume != 0);
            return pids;
        }
        finally { Marshal.FreeHGlobal(buffer); CloseServiceHandle(manager); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceEntry
    {
        public IntPtr Name, DisplayName;
        public int Type, State, Controls, ExitCode, ServiceExitCode, CheckPoint, WaitHint, Pid, Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatus { public IntPtr Status; public nuint Information; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RmProcess
    {
        public int Pid;
        public FileTime Created;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string Service;
        public int Type;
        public uint Status, Session;
        public int Restartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern int RmStartSession(out uint session, uint flags, StringBuilder key);
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern int RmRegisterResources(uint session, uint count, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] paths, uint appCount, IntPtr apps, uint serviceCount, IntPtr services);
    [DllImport("rstrtmgr.dll")] private static extern int RmGetList(uint session, out uint needed, ref uint count, [In, Out] RmProcess[]? processes, out uint reason);
    [DllImport("rstrtmgr.dll")] private static extern int RmEndSession(uint session);
    [DllImport("rstrtmgr.dll")] private static extern int RmCancelCurrentTask(uint session);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)] private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, IntPtr attributes, uint disposition, uint flags, IntPtr template);
    [DllImport("ntdll.dll")] private static extern int NtQueryInformationFile(SafeFileHandle file, out IoStatus status, [Out] byte[] data, int length, int infoClass);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] private static extern bool GetProcessTimes(SafeProcessHandle handle, out long created, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern bool QueryFullProcessImageNameW(SafeProcessHandle handle, uint flags, StringBuilder path, ref int size);
    [DllImport("kernel32.dll")] private static extern bool IsProcessCritical(SafeProcessHandle handle, out bool critical);
    [DllImport("kernel32.dll")] private static extern bool GetProcessInformation(SafeProcessHandle handle, int infoClass, out uint result, int size);
    [DllImport("advapi32.dll")] private static extern bool OpenProcessToken(SafeProcessHandle handle, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll")] private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int infoClass, out int value, int size, out int actualSize);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern IntPtr OpenSCManagerW(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern bool EnumServicesStatusExW(IntPtr manager, int infoLevel, uint types, uint states, IntPtr buffer, int size, out int needed, out int count, ref int resume, string? group);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("user32.dll")] private static extern IntPtr GetShellWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);
    [DllImport("user32.dll")] private static extern bool IsWindowEnabled(IntPtr window);
    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)] private static extern bool PostMessageW(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(SafeProcessHandle process, uint exitCode);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);
}
