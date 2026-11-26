using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace IMOwner;

internal static class SingleInstance
{
    private const int MaxPacket = 256 * 1024;
    private const byte Ready = 1, Accepted = 2, Retry = 3, Invalid = 4, DifferentToken = 5, Unknown = 6;
    private const string PermissionsMessage = "现有 IMOwner 窗口使用不同的权限或登录凭据。请在该窗口中添加目标，或关闭该窗口后重新打开。";

    public static int Run(string[] args, StartupAction action, string[] paths)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var context = PeerContext.Read(identity);
        if (context.Integrity < 8192)
            throw new UnauthorizedAccessException("请从标准权限或管理员权限的 Windows 桌面打开 IMOwner。");
        string name = $"IMOwner.GUI.{context.Session}.{context.User}";
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(identity.User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        byte[] data = JsonSerializer.SerializeToUtf8Bytes(args);
        var clock = Stopwatch.StartNew();
        do
        {
            using var pipe = TryCreate(name, security);
            if (pipe is not null)
            {
                using var window = new MainWindow(action, paths);
                _ = window.Handle;
                using var closing = new CancellationTokenSource();
                var listener = Task.Run(() => Listen(pipe, window, context, closing.Token));
                try { Application.Run(window); }
                finally { closing.Cancel(); listener.GetAwaiter().GetResult(); }
                return 0;
            }
            if (Forward(name, data, context).GetAwaiter().GetResult()) return 0;
            Thread.Sleep(60);
        } while (clock.Elapsed < TimeSpan.FromSeconds(30));
        throw new IOException("现有窗口暂时无法接收请求。请检查该窗口后重试。");
    }

    private static NamedPipeServerStream? TryCreate(string name, PipeSecurity security)
    {
        try
        {
            return NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.FirstPipeInstance | PipeOptions.Asynchronous, 0, 0, security);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException &&
            (ex.HResult & 0xffff) is 5 or 183 or 231) { return null; }
    }

    private static async Task<bool> Forward(string name, byte[] data, PeerContext context)
    {
        using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous);
        bool submitted = false;
        try
        {
            await pipe.ConnectAsync(500).ConfigureAwait(false);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(18));
            var status = new byte[1];
            await pipe.ReadExactlyAsync(status, deadline.Token).ConfigureAwait(false);
            if (status[0] == DifferentToken) throw new UnauthorizedAccessException(PermissionsMessage);
            if (status[0] != Ready) return false;
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid) || !context.Matches(pid))
                throw new UnauthorizedAccessException(PermissionsMessage);
            AllowSetForegroundWindow(pid);
            var packet = new byte[sizeof(int) + data.Length];
            BinaryPrimitives.WriteInt32LittleEndian(packet, data.Length);
            data.CopyTo(packet, sizeof(int));
            submitted = true;
            await pipe.WriteAsync(packet, deadline.Token).ConfigureAwait(false);
            await pipe.ReadExactlyAsync(status, deadline.Token).ConfigureAwait(false);
            return status[0] switch
            {
                Accepted => true,
                Retry => false, // Explicitly rejected before being added to the GUI queue.
                Invalid => throw new ArgumentException("现有窗口无法识别此启动请求。"),
                _ => throw new IOException("接收状态未知。")
            };
        }
        catch (UnauthorizedAccessException ex) { throw new UnauthorizedAccessException(PermissionsMessage, ex); }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
        {
            if (submitted)
                throw new IOException("未收到现有窗口的接收确认。请检查该窗口及操作记录，以免重复执行。", ex);
            return false;
        }
    }

    private static async Task Listen(NamedPipeServerStream pipe, MainWindow window, PeerContext context, CancellationToken closing)
    {
        while (!closing.IsCancellationRequested)
        {
            bool connected = false;
            try
            {
                await pipe.WaitForConnectionAsync(closing).ConfigureAwait(false);
                connected = true;
                if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) || !context.Matches(pid))
                    await Reply(pipe, DifferentToken).ConfigureAwait(false);
                else
                {
                    byte response;
                    try
                    {
                        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(closing);
                        deadline.CancelAfter(TimeSpan.FromSeconds(5));
                        await pipe.WriteAsync(new byte[] { Ready }, deadline.Token).ConfigureAwait(false);
                        var header = new byte[sizeof(int)];
                        await pipe.ReadExactlyAsync(header, deadline.Token).ConfigureAwait(false);
                        int size = BinaryPrimitives.ReadInt32LittleEndian(header);
                        if (size < 2 || size > MaxPacket) throw new InvalidDataException();
                        var payload = new byte[size];
                        await pipe.ReadExactlyAsync(payload, deadline.Token).ConfigureAwait(false);
                        var args = JsonSerializer.Deserialize<string[]>(payload);
                        response = Program.TryParseLaunch(args, out var action, out var paths)
                            ? await Dispatch(window, action, paths, closing).ConfigureAwait(false) : Invalid;
                    }
                    catch (OperationCanceledException) { response = Retry; }
                    catch (Exception ex) when (ex is JsonException or InvalidDataException) { response = Invalid; }
                    await Reply(pipe, response).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or UnauthorizedAccessException) { }
            finally
            {
                if (connected) pipe.Disconnect();
            }
        }
    }

    private static async Task Reply(NamedPipeServerStream pipe, byte status)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        await pipe.WriteAsync(new[] { status }, deadline.Token).ConfigureAwait(false);
        // The client closes after reading the acknowledgement. Disconnect would discard unread bytes.
        await pipe.ReadAsync(new byte[1], deadline.Token).ConfigureAwait(false);
    }

    private static async Task<byte> Dispatch(MainWindow window, StartupAction action, string[] paths, CancellationToken closing)
    {
        var result = new TaskCompletionSource<byte>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(closing);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        int claimed = 0;
        using var stop = deadline.Token.Register(() =>
        {
            // A timed-out callback must never enqueue after the client has been told to retry.
            if (Interlocked.Exchange(ref claimed, 1) == 0) result.TrySetResult(Retry);
        });
        try
        {
            window.BeginInvoke(() =>
            {
                if (Interlocked.Exchange(ref claimed, 1) != 0) return;
                try { result.TrySetResult(window.AcceptLaunch(action, paths) ? Accepted : Retry); }
                catch (Exception) { result.TrySetResult(Unknown); }
            });
        }
        catch (InvalidOperationException) { result.TrySetResult(Retry); }
        return await result.Task.ConfigureAwait(false);
    }

    private sealed record PeerContext(string User, int Integrity, long Logon, uint Session)
    {
        internal static PeerContext Read(WindowsIdentity identity)
        {
            var token = identity.AccessToken;
            var level = ReadInfo(token, 25, ptr => new SecurityIdentifier(Marshal.ReadIntPtr(ptr)).Value);
            // TOKEN_STATISTICS begins with two LUIDs, TokenId and AuthenticationId.
            var logon = ReadInfo(token, 10, ptr => Marshal.ReadInt64(ptr, 8));
            var session = ReadInfo(token, 12, ptr => (uint)Marshal.ReadInt32(ptr));
            return new(identity.User!.Value, int.Parse(level[(level.LastIndexOf('-') + 1)..]), logon, session);
        }

        internal bool Matches(uint processId)
        {
            using var process = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, processId);
            if (process.IsInvalid || !OpenProcessToken(process, 8 /* TOKEN_QUERY */, out var token)) return false;
            using (token)
            {
                try
                {
                    using var identity = new WindowsIdentity(token.DangerousGetHandle());
                    return this == Read(identity);
                }
                catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or ArgumentException) { return false; }
            }
        }

        private static T ReadInfo<T>(SafeAccessTokenHandle token, int type, Func<nint, T> read)
        {
            GetTokenInformation(token, type, 0, 0, out int length);
            if (length is <= 0 or > 4096) throw new Win32Exception(Marshal.GetLastWin32Error());
            var buffer = Marshal.AllocHGlobal(length);
            try
            {
                if (!GetTokenInformation(token, type, buffer, length, out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
                return read(buffer);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
    }

    [DllImport("kernel32.dll")] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll")] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("user32.dll")] private static extern bool AllowSetForegroundWindow(uint pid);
    [DllImport("kernel32.dll")] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint processId);
    [DllImport("advapi32.dll")] private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int type, nint buffer, int length, out int needed);
}
