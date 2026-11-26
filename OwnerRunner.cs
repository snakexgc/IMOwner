using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace IMOwner;

internal static class OwnerRunner
{
    private const int MaxRequestBytes = 16 * 1024 * 1024;
    private const int MaxLogBytes = 256 * 1024;
    private sealed record Request(string OwnerSid, bool Recursive, string[] Paths, bool GrantFullControl);

    public static Task<int> RunAsync(IReadOnlyList<string> paths, string ownerSid, bool recursive,
        Action<string> log, CancellationToken token, bool grantFullControl = false)
    {
        var request = new Request(ownerSid, recursive, paths.ToArray(), grantFullControl);
        return Task.Run(async () =>
        {
            try
            {
                token.ThrowIfCancellationRequested();
                var sid = Validate(request);
                if (IsAdministrator()) return Apply(request, sid, log, token);
                var roots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var stablePaths = new string[request.Paths.Length];
                for (int i = 0; i < stablePaths.Length; i++)
                {
                    token.ThrowIfCancellationRequested();
                    stablePaths[i] = ResolveForElevation(request.Paths[i], roots, new(StringComparer.OrdinalIgnoreCase));
                }
                var resolved = request with { Paths = stablePaths };
                ValidateWorkerPaths(resolved);
                return await RunElevated(resolved, log, token);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                log("已取消所有权操作。");
                return 2;
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                log("已取消管理员授权。");
                return 2;
            }
            catch (Exception ex)
            {
                log($"所有权操作失败：{ex.Message}");
                return 1;
            }
        });
    }

    private static SecurityIdentifier Validate(Request request)
    {
        if (request.Paths is not { Length: > 0 and <= 65536 } ||
            request.Paths.Any(path => string.IsNullOrWhiteSpace(path) || path.Length > 32767 ||
                !Path.IsPathFullyQualified(path) || path.Any(char.IsControl)))
            throw new InvalidDataException("目标清单必须包含有效的文件或文件夹完整路径。");
        return new SecurityIdentifier(request.OwnerSid);
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static bool IsVolumePath(string path) =>
        path.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase);

    private static bool IsUncPath(string path) =>
        path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase) ||
        (path.StartsWith(@"\\", StringComparison.Ordinal) && !path.StartsWith(@"\\?\", StringComparison.Ordinal));

    private static void ValidateWorkerPaths(Request request)
    {
        foreach (string path in request.Paths)
        {
            string normalized = Ownership.NormalizePath(path);
            if (normalized.Length > 32767 || normalized != path || !(IsVolumePath(path) || IsUncPath(path)))
                throw new InvalidDataException($"无法跨管理员会话确认此路径，请重新选择目标：{path}");
        }
    }

    private static string ResolveForElevation(string input, Dictionary<string, string> roots, HashSet<string> visited)
    {
        string path = Ownership.NormalizePath(input);
        if (IsVolumePath(path) || IsUncPath(path)) return path;
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) path = path[4..];
        string drive = path[..2];
        if (!roots.TryGetValue(drive, out string? root))
        {
            if (!visited.Add(drive))
                throw new IOException($"盘符 {drive} 的映射构成循环，请使用目标的完整路径。");
            string? device = DeviceTarget(drive);
            if (device is null)
                throw new IOException($"无法读取盘符 {drive} 的映射，请使用目标的卷路径或 UNC 共享路径。");
            if (device.StartsWith(@"\??\", StringComparison.Ordinal))
            {
                // SUBST may itself refer to another SUBST, a mapped drive or a UNC share.
                root = ResolveForElevation(@"\\?\" + device[4..], roots, visited);
            }
            else if (GetDriveType(drive + @"\") == 4 /* DRIVE_REMOTE */)
            {
                var remote = new StringBuilder(32768);
                int length = remote.Capacity;
                int error = WNetGetConnection(drive, remote, ref length);
                if (error != 0)
                    throw new IOException($"无法解析网络驱动器 {drive}，请使用 UNC 共享路径（Windows 错误 {error}）。");
                string share = Ownership.NormalizePath(remote.ToString());
                if (!IsUncPath(share)) throw new IOException($"网络驱动器 {drive} 没有可确认的 UNC 共享路径。");
                root = share.StartsWith(@"\\?\", StringComparison.Ordinal) ? share : @"\\?\UNC\" + share[2..];
            }
            else
            {
                var volume = new StringBuilder(64);
                if (!GetVolumeNameForVolumeMountPoint(drive + @"\", volume, volume.Capacity))
                    throw new IOException($"无法确定盘符 {drive} 的卷标识，请重新选择目标或使用 UNC 共享路径。");
                root = Ownership.NormalizePath(volume.ToString());
                // A custom DOS alias can point into a volume. Only a verified volume root is interchangeable.
                if (!IsVolumePath(root) || !string.Equals(DeviceTarget(root[4..].TrimEnd('\\')), device,
                        StringComparison.OrdinalIgnoreCase))
                    throw new IOException($"无法确认盘符 {drive} 对应的卷根目录，请使用原始路径。");
            }
            roots.Add(drive, root);
        }
        return path.Length <= 3 ? root : Path.Join(root, path[3..]);
    }

    private static string? DeviceTarget(string name)
    {
        var buffer = new StringBuilder(32768);
        return QueryDosDevice(name, buffer, buffer.Capacity) == 0 ? null : buffer.ToString();
    }

    private static string[] DisplayTargets(string[] paths)
    {
        var aliases = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        return paths.Select(path =>
        {
            if (!IsVolumePath(path)) return path;
            string volume = path[..(path.IndexOf('}') + 2)];
            if (!aliases.TryGetValue(volume, out string? alias))
            {
                // List only drive roots for this volume and verify the worker's current DOS namespace.
                string? volumeDevice = DeviceTarget(volume[4..^1]);
                var names = new char[32768];
                if (volumeDevice is not null && GetVolumePathNamesForVolumeName(volume, names, names.Length, out int used))
                {
                    alias = new string(names, 0, used).Split('\0', StringSplitOptions.RemoveEmptyEntries)
                        .FirstOrDefault(name => name.Length == 3 && name[1] == ':' &&
                            string.Equals(DeviceTarget(name[..2]), volumeDevice, StringComparison.OrdinalIgnoreCase));
                }
                aliases.Add(volume, alias);
            }
            return alias is null ? path : $"{alias}{path[volume.Length..]}    [{path}]";
        }).ToArray();
    }

    private static int Apply(Request request, SecurityIdentifier sid, Action<string> log, CancellationToken token)
    {
        OwnershipResult result = default;
        try
        {
            Ownership.Apply(request.Paths, sid, request.Recursive, log, token, out result, request.GrantFullControl);
        }
        finally { result.LogSummary(log); }
        token.ThrowIfCancellationRequested();
        return result.Failed == 0 && result.AccessFailed == 0 ? 0 : 1;
    }

    private static async Task<int> RunElevated(Request request, Action<string> log, CancellationToken token)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(request);
        if (payload.Length > MaxRequestBytes)
            throw new InvalidDataException("选中的路径超过单次操作上限，请分批处理。");
        string id = Guid.NewGuid().ToString("N");
        using var pipe = CreateServer(id);
        var start = new ProcessStartInfo(Application.ExecutablePath)
        {
            Verb = "runas", UseShellExecute = true, WorkingDirectory = Environment.SystemDirectory
        };
        start.ArgumentList.Add("--owner-worker");
        start.ArgumentList.Add(id);
        start.ArgumentList.Add(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
        start.ArgumentList.Add(Convert.ToHexString(SHA256.HashData(payload)));
        token.ThrowIfCancellationRequested();
        using var child = Process.Start(start) ?? throw new IOException("无法启动管理员进程。");
        Task exited = child.WaitForExitAsync();
        bool delivered = false;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));
            do
            {
                Task connecting = pipe.WaitForConnectionAsync(deadline.Token);
                if (await Task.WhenAny(connecting, exited) == exited && !connecting.IsCompletedSuccessfully)
                    throw new IOException("管理员进程在建立连接前退出。");
                await connecting;
                if (GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint peer) && peer == child.Id)
                    break;
                pipe.Disconnect();
            } while (true);

            await WriteFrame(pipe, payload, token);
            delivered = true;
            using var notifyWorker = token.Register(() => { _ = SignalCancellation(pipe); });
            while (true)
            {
                // Keep receiving errors and the partial counts while the worker stops.
                byte[] frame = await ReadFrame(pipe, MaxLogBytes, CancellationToken.None);
                if (frame.Length == 0) break;
                log(Encoding.UTF8.GetString(frame));
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            throw new TimeoutException("等待管理员进程连接超时。");
        }
        finally
        {
            // EOF cancels a running worker and also dismisses an unanswered confirmation.
            pipe.Dispose();
            if (delivered) await exited;
        }
        token.ThrowIfCancellationRequested();
        return child.ExitCode;
    }

    private static NamedPipeServerStream CreateServer(string id)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var security = new PipeSecurity();
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var network = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
        security.AddAccessRule(new PipeAccessRule(network, PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(identity.User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        // UAC may use a different administrator's credentials.
        security.AddAccessRule(new PipeAccessRule(admins, PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance,
            AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create("IMOwner-" + id, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, security);
    }

    public static int Worker(string[] args)
    {
        try
        {
            if (args is not ["--owner-worker", var id, var parent, var digest] ||
                !Guid.TryParseExact(id, "N", out _) || !uint.TryParse(parent, NumberStyles.None,
                    CultureInfo.InvariantCulture, out uint expectedPeer) ||
                digest.Length != 64 || !IsAdministrator())
                return 1;

            byte[] hash = Convert.FromHexString(digest);
            // Do not let a lower-integrity server impersonate the elevated client.
            using var pipe = new NamedPipeClientStream(".", "IMOwner-" + id, PipeDirection.InOut,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous);
            pipe.Connect(30000);
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint peer) || peer != expectedPeer)
                return 1;

            void Log(string line)
            {
                // One native error may include a long file path. Bound each record independently.
                byte[] bytes = Encoding.UTF8.GetBytes(line.Length > 65535 ? line[..65535] + "…" : line);
                if (bytes.Length > 0) WriteFrame(pipe, bytes, CancellationToken.None).GetAwaiter().GetResult();
            }

            int result;
            try
            {
                byte[] payload;
                using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
                {
                    try { payload = ReadFrame(pipe, MaxRequestBytes, deadline.Token).GetAwaiter().GetResult(); }
                    catch (OperationCanceledException) { throw new TimeoutException("等待所有权清单超时。"); }
                }
                if (!CryptographicOperations.FixedTimeEquals(hash, SHA256.HashData(payload)))
                    throw new InvalidDataException("清单校验失败。");
                var request = JsonSerializer.Deserialize<Request>(payload) ?? throw new InvalidDataException("清单为空。");
                var sid = Validate(request);
                ValidateWorkerPaths(request);
                using var cancel = new CancellationTokenSource();
                using var stop = new CancellationTokenSource();
                var disconnect = WatchCaller(pipe, cancel, stop.Token);
                try
                {
                    if (Confirm(request, sid, cancel.Token))
                        result = Apply(request, sid, Log, cancel.Token);
                    else
                    {
                        Log("已取消所有权操作。");
                        result = 2;
                    }
                }
                finally
                {
                    stop.Cancel();
                    disconnect.GetAwaiter().GetResult();
                }
            }
            catch (OperationCanceledException) { result = 2; }
            catch (Exception ex) { Log($"所有权操作失败：{ex.Message}"); result = 1; }
            WriteFrame(pipe, [], CancellationToken.None).GetAwaiter().GetResult();
            return result;
        }
        catch (Exception) { return 1; } // The caller may already have closed its pipe.
    }

    private static async Task WatchCaller(Stream pipe, CancellationTokenSource cancel, CancellationToken stop)
    {
        try { await pipe.ReadAsync(new byte[1], stop).ConfigureAwait(false); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return; }
        catch (IOException) { }
        cancel.Cancel();
    }

    private static async Task SignalCancellation(Stream pipe)
    {
        try { await pipe.WriteAsync(new byte[] { 1 }).ConfigureAwait(false); }
        catch (IOException) { }
        catch (ObjectDisposedException) { }
    }

    private static async Task WriteFrame(Stream stream, byte[] bytes, CancellationToken token)
    {
        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, bytes.Length);
        await stream.WriteAsync(header, token).ConfigureAwait(false);
        if (bytes.Length > 0) await stream.WriteAsync(bytes, token).ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadFrame(Stream stream, int maxBytes, CancellationToken token)
    {
        var header = new byte[sizeof(int)];
        await stream.ReadExactlyAsync(header, token).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length < 0 || length > maxBytes) throw new InvalidDataException("消息长度无效。");
        var bytes = new byte[length];
        if (length > 0) await stream.ReadExactlyAsync(bytes, token).ConfigureAwait(false);
        return bytes;
    }

    private static bool Confirm(Request request, SecurityIdentifier sid, CancellationToken token)
    {
        string owner = sid.Value;
        try { owner = $"{sid.Translate(typeof(NTAccount)).Value}  ({sid.Value})"; }
        catch (IdentityNotMappedException) { }

        using var form = new Form();
        Ui.Window(form, "IMOwner · 确认更改所有者", new Size(660, 420), new Size(480, 340));
        var layout = Ui.Rows(48, 40, 34, request.GrantFullControl ? 32 : 0, -100, 48);
        layout.Padding = new Padding(16);
        layout.Controls.Add(Ui.Label("确认更改所有者", title: true), 0, 0);
        var account = new TextBox { ReadOnly = true, Text = owner, Dock = DockStyle.Fill, AccessibleName = "新所有者" };
        var accountRow = new TableLayoutPanel { ColumnCount = 2, RowCount = 1, Dock = DockStyle.Fill, Margin = Padding.Empty };
        accountRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 88));
        accountRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        accountRow.Controls.Add(Ui.Label("新所有者"), 0, 0);
        accountRow.Controls.Add(account, 1, 0);
        layout.Controls.Add(accountRow, 0, 1);
        layout.Controls.Add(Ui.Label($"所选目标 {request.Paths.Length} 项　·　" +
            (request.Recursive ? "包含文件夹中的子项" : "仅更改所选项")), 0, 2);
        if (request.GrantFullControl)
            layout.Controls.Add(Ui.Label("确认所有权后，向上述新所有者授予完全控制权。"), 0, 3);
        var targets = new TextBox { Multiline = true, ReadOnly = true, WordWrap = false,
            ScrollBars = ScrollBars.Both, Dock = DockStyle.Fill, Lines = DisplayTargets(request.Paths), AccessibleName = "所选目标完整路径" };
        layout.Controls.Add(targets, 0, 4);
        var cancel = Ui.Button("取消");
        cancel.DialogResult = DialogResult.Cancel;
        var approve = Ui.Button(request.GrantFullControl ? "更改并授权" : "更改所有者", primary: true);
        approve.DialogResult = DialogResult.OK;
        var buttons = Ui.Actions(cancel, approve);
        buttons.FlowDirection = FlowDirection.RightToLeft;
        buttons.Padding = new Padding(0, 8, 0, 0);
        layout.Controls.Add(buttons, 0, 5);
        form.Controls.Add(layout);
        form.CancelButton = cancel;
        form.AcceptButton = cancel;
        form.ActiveControl = cancel;
        using var timer = new System.Windows.Forms.Timer { Interval = 200, Enabled = true };
        timer.Tick += (_, _) => { if (token.IsCancellationRequested) form.DialogResult = DialogResult.Cancel; };
        return !token.IsCancellationRequested && form.ShowDialog() == DialogResult.OK && !token.IsCancellationRequested;
    }

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern uint GetDriveType(string root);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int QueryDosDevice(string name, StringBuilder target, int capacity);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPoint(string root, StringBuilder volume, int capacity);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumePathNamesForVolumeName(string volume, [Out] char[] names, int capacity, out int used);

    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    private static extern int WNetGetConnection(string drive, StringBuilder remote, ref int capacity);
}
