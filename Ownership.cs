using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace IMOwner;

internal readonly record struct OwnershipResult(int Changed, int Failed, int AlreadyOwned, int ReparsePoints,
    int AccessGranted = 0, int AccessAlreadyGranted = 0, int AccessFailed = 0, bool GrantFullControl = false)
{
    public int Skipped => AlreadyOwned + ReparsePoints;

    public void LogSummary(Action<string> log)
    {
        log((GrantFullControl ? "所有者：" : "") + $"已更改 {Changed} 项，失败 {Failed} 项，跳过 {Skipped} 项。");
        if (AlreadyOwned > 0) log($"  已是目标所有者，跳过 {AlreadyOwned} 项");
        if (ReparsePoints > 0) log($"  路径含链接等重解析点，跳过 {ReparsePoints} 项");
        if (GrantFullControl)
            log($"完全控制权限：已授权 {AccessGranted} 项，已有授权 {AccessAlreadyGranted} 项，授权失败 {AccessFailed} 项。");
    }
}

internal static class Ownership
{
    private const int ErrorReparsePointEncountered = 4395;

    public static SecurityIdentifier ResolveOwner(string nameOrSid)
    {
        if (string.IsNullOrWhiteSpace(nameOrSid))
            throw new ArgumentException("请输入账户名或 SID。");
        var value = nameOrSid.Trim();
        if (value.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
            return new SecurityIdentifier(value);
        if (value.StartsWith(@".\", StringComparison.Ordinal))
            value = Environment.MachineName + value[1..];
        return (SecurityIdentifier)new NTAccount(value).Translate(typeof(SecurityIdentifier));
    }

    public static void Apply(IReadOnlyList<string> paths, SecurityIdentifier owner, bool recursive,
        Action<string> log, CancellationToken cancellation, out OwnershipResult result, bool grantFullControl = false)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(owner);
        ArgumentNullException.ThrowIfNull(log);
        var operation = new Operation(owner, recursive, grantFullControl, log, cancellation);
        try
        {
            cancellation.ThrowIfCancellationRequested();
            // A private token confines the enabled privileges to this synchronous operation.
            using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query | TokenAccessLevels.Duplicate);
            if (!DuplicateTokenEx(identity.AccessToken, TokenAccessLevels.Query | TokenAccessLevels.AdjustPrivileges
                | TokenAccessLevels.Impersonate | TokenAccessLevels.Duplicate, 0, 2, 2, out var token))
                throw LastError();
            using (token)
            {
                foreach (var name in new[] { "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege" })
                {
                    if (!LookupPrivilegeValue(null, name, out var luid))
                        throw LastError();
                    var state = new TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
                    if (!AdjustTokenPrivileges(token, false, ref state, 0, 0, 0))
                        throw LastError();
                    // ERROR_NOT_ALL_ASSIGNED means this token can still use its ordinary access rights.
                }
                WindowsIdentity.RunImpersonated(token, () =>
                {
                    foreach (var path in paths)
                    {
                        cancellation.ThrowIfCancellationRequested();
                        operation.VisitSelection(path);
                    }
                });
            }
        }
        finally
        {
            result = operation.Result;
        }
    }

    private sealed class Operation(SecurityIdentifier owner, bool recursive, bool grantFullControl,
        Action<string> log, CancellationToken cancellation)
    {
        private readonly byte[] ownerBytes = ToBytes(owner);
        private int changed, failed, alreadyOwned, reparsePoints;
        private int accessGranted, accessAlreadyGranted, accessFailed;
        public OwnershipResult Result => new(changed, failed, alreadyOwned, reparsePoints,
            accessGranted, accessAlreadyGranted, accessFailed, grantFullControl);

        public void VisitSelection(string input)
        {
            var ancestors = new Stack<SafeFileHandle>();
            try
            {
                var path = NormalizePath(input);
                var root = Path.GetPathRoot(path)!;
                var name = Path.TrimEndingDirectorySeparator(root);
                var components = path[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
                var extendedRoot = root.StartsWith(@"\\?\", StringComparison.Ordinal) ? root :
                    root.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + root[2..] : @"\\?\" + root;
                SafeFileHandle OpenRoot(uint access) => CheckHandle(CreateFile(
                    Path.EndsInDirectorySeparator(extendedRoot) ? extendedRoot : extendedRoot + "\\",
                    access, ShareReadWrite, 0, 3, OpenFlags, 0));
                var current = OpenRoot(ReadAttributes | Traverse);
                ancestors.Push(current);
                if (GetFileType(current) != 1)
                    throw new IOException("请选择磁盘上的文件或文件夹。");

                for (int index = 0; index < components.Length - 1; index++)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (SkipReparse(Information(current), name))
                        return;
                    name = Path.Combine(name, components[index]);
                    current = OpenChild(current, components[index], ReadAttributes | Traverse, ignoreCase: true);
                    ancestors.Push(current);
                }
                var parentInfo = Information(current);
                if (SkipReparse(parentInfo, name))
                    return;
                if (components.Length == 0)
                    VisitTree(access => OpenSame(OpenRoot, access, parentInfo), path);
                else
                    VisitTree(access => OpenChild(current, components[^1], access, ignoreCase: true), path);
            }
            catch (Exception ex) when (IsFileError(ex)) { Report(input, ex); }
            finally
            {
                while (ancestors.TryPop(out var handle))
                    handle.Dispose();
            }
        }

        private void VisitTree(Func<uint, SafeFileHandle> open, string path)
        {
            var stack = new Stack<DirectoryCursor>();
            try
            {
                Visit(open, path, stack);
                while (stack.TryPeek(out var cursor))
                {
                    cancellation.ThrowIfCancellationRequested();
                    bool hasNext;
                    try { hasNext = cursor.Names.MoveNext(); }
                    catch (Exception ex) when (IsFileError(ex))
                    {
                        Report("无法枚举 " + cursor.Path, ex);
                        hasNext = false;
                    }
                    if (!hasNext)
                    {
                        stack.Pop().Dispose();
                        continue;
                    }
                    var child = cursor.Names.Current;
                    var childPath = Path.Join(cursor.Path, child);
                    try
                    {
                        Visit(access => OpenChild(cursor.Handle, child, access, ignoreCase: false), childPath, stack);
                    }
                    catch (Exception ex) when (IsFileError(ex)) { Report(childPath, ex); }
                }
            }
            finally
            {
                while (stack.TryPop(out var cursor))
                    cursor.Dispose();
            }
        }

        private void Visit(Func<uint, SafeFileHandle> open, string path, Stack<DirectoryCursor> stack)
        {
            using var handle = OpenForInspection(open);
            var info = Information(handle);
            if (SkipReparse(info, path))
                return;
            try
            {
                cancellation.ThrowIfCancellationRequested();
                if (AlreadyOwned(handle, owner))
                    alreadyOwned++;
                else
                {
                    using var writable = OpenSame(open, WriteOwner, info);
                    if (!info.Attributes.HasFlag(FileAttributes.Directory) && info.NumberOfLinks > 1)
                        log($"硬链接共用所有者（{info.NumberOfLinks} 个名称）：{path}");
                    uint error = SetSecurityInfo(writable, 1, 1, ownerBytes, 0, 0, 0);
                    if (error != 0)
                        throw new Win32Exception((int)error);
                    changed++;
                }
                if (grantFullControl)
                {
                    cancellation.ThrowIfCancellationRequested();
                    try
                    {
                        if (GrantFullControl(open, info, owner))
                        {
                            accessGranted++;
                            if (!info.Attributes.HasFlag(FileAttributes.Directory) && info.NumberOfLinks > 1)
                                log($"硬链接共用访问权限（{info.NumberOfLinks} 个名称）：{path}");
                        }
                        else
                            accessAlreadyGranted++;
                    }
                    catch (Exception ex) when (IsFileError(ex) &&
                        ex is not Win32Exception { NativeErrorCode: ErrorReparsePointEncountered })
                    {
                        accessFailed++;
                        log($"完全控制权限授权失败：{path}（{ex.Message}）");
                    }
                }
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorReparsePointEncountered)
            {
                RecordReparsePoint(path);
                return;
            }
            catch (Exception ex) when (IsFileError(ex)) { Report(path, ex); }

            if (recursive && info.Attributes.HasFlag(FileAttributes.Directory))
            {
                try { stack.Push(new DirectoryCursor(path, OpenSame(open, ListDirectory | Traverse, info))); }
                catch (Exception ex) when (IsFileError(ex)) { Report("无法打开目录以枚举子项 " + path, ex); }
            }
        }

        private bool SkipReparse(HandleInformation info, string path)
        {
            if (!info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                return false;
            RecordReparsePoint(path);
            return true;
        }

        private void RecordReparsePoint(string path)
        {
            reparsePoints++;
            log($"路径含重解析点，已跳过：{path}");
        }

        private void Report(string path, Exception error)
        {
            if (error is Win32Exception { NativeErrorCode: ErrorReparsePointEncountered })
            {
                RecordReparsePoint(path);
                return;
            }
            failed++;
            log($"失败：{path}（{error.Message}）");
        }
    }

    private static bool IsFileError(Exception e) =>
        e is Win32Exception or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException;

    internal static string NormalizePath(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            throw new ArgumentException("路径不能为空。");
        if (input.Contains('\0'))
            throw new ArgumentException("文件路径无效。");
        if (input.StartsWith(@"\\?\", StringComparison.Ordinal))
            return ValidateExtendedPath(input);

        var path = input.Replace('/', '\\');
        bool unc = path.StartsWith(@"\\", StringComparison.Ordinal);
        if (unc)
            ValidateShare(path, 2);
        else if (!HasDriveRoot(path.AsSpan()))
            throw new ArgumentException("请输入包含盘符或网络共享名的绝对路径。");
        if (path.AsSpan(unc ? 0 : 2).Contains(':'))
            throw new ArgumentException("文件路径无效。");
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }

    private static string ValidateExtendedPath(string path)
    {
        // Extended Win32 paths deliberately bypass DOS name normalization. A trailing
        // period or space may denote a different file from the corresponding DOS name.
        const string volumePrefix = @"\\?\Volume";
        const int guidLength = 38; // canonical braces, hyphens and 32 hexadecimal digits
        int componentStart;
        if (HasDriveRoot(path.AsSpan(4)))
            componentStart = 7;
        else if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            componentStart = ValidateShare(path, 8);
            path = @"\\?\UNC\" + path[8..]; // Path.GetPathRoot recognizes the uppercase UNC prefix.
        }
        else if (path.StartsWith(volumePrefix, StringComparison.OrdinalIgnoreCase))
        {
            int separator = volumePrefix.Length + guidLength;
            if (path.Length <= separator || path[separator] != '\\'
                || !Guid.TryParseExact(path.AsSpan(volumePrefix.Length, guidLength), "B", out var volume)
                || !path.AsSpan(volumePrefix.Length, guidLength).Equals(volume.ToString("B"), StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("卷 GUID 路径无效。");
            componentStart = separator + 1;
            path = volumePrefix + volume.ToString("B") + path[separator..];
        }
        else
            throw new ArgumentException("扩展路径必须包含盘符、UNC 共享名或卷 GUID。");

        if (path.Contains('/') || path.AsSpan(componentStart).Contains(':'))
            throw new ArgumentException("扩展路径包含无效字符。");
        var parts = path[componentStart..].Split('\\');
        for (int i = 0; i < parts.Length; i++)
            if (parts[i] is "." or ".." || (parts[i].Length == 0 && i < parts.Length - 1))
                throw new ArgumentException("扩展路径包含无效的目录项。");
        return path;
    }

    private static bool HasDriveRoot(ReadOnlySpan<char> path) =>
        path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\';

    private static int ValidateShare(string path, int serverStart)
    {
        int serverEnd = path.IndexOf('\\', serverStart);
        if (serverEnd <= serverStart)
            throw new ArgumentException("请输入有效的网络共享路径。");
        int shareEnd = path.IndexOf('\\', serverEnd + 1);
        string server = path[serverStart..serverEnd];
        string share = path[(serverEnd + 1)..(shareEnd < 0 ? path.Length : shareEnd)];
        if (server is "." or ".." or "?" || share is "" or "." or ".."
            || server.Contains(':') || share.Contains(':')
            || share.Equals("pipe", StringComparison.OrdinalIgnoreCase)
            || share.Equals("mailslot", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("请输入有效的网络共享路径。");
        return shareEnd < 0 ? path.Length : shareEnd + 1;
    }

    private static byte[] ToBytes(SecurityIdentifier sid)
    {
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static bool AlreadyOwned(SafeFileHandle handle, SecurityIdentifier owner)
    {
        var error = GetSecurityInfo(handle, 1, 1, out var sid, 0, 0, 0, out var descriptor);
        if (error != 0)
            return false;
        try { return sid != 0 && owner.Equals(new SecurityIdentifier(sid)); }
        finally { LocalFree(descriptor); }
    }

    private static bool GrantFullControl(Func<uint, SafeFileHandle> open, HandleInformation info, SecurityIdentifier owner)
    {
        const uint daclInformation = 4;
        const int fullControl = (int)FileSystemRights.FullControl;
        using var file = OpenForAccessRules(open, info);
        uint error = GetSecurityInfo(file, 1, daclInformation, out _, 0, 0, 0, out var descriptor);
        if (error != 0)
            throw new Win32Exception((int)error);
        RawSecurityDescriptor security;
        try
        {
            var bytes = new byte[GetSecurityDescriptorLength(descriptor)];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            security = new RawSecurityDescriptor(bytes, 0);
        }
        finally { LocalFree(descriptor); }

        var acl = security.DiscretionaryAcl;
        if (acl is null) return false; // A null DACL already allows everyone full access.
        int insertion = acl.Count;
        int granted = 0, deniedByInheritance = 0;
        for (int index = 0; index < acl.Count; index++)
        {
            var entry = acl[index];
            if (entry.IsInherited)
                insertion = Math.Min(insertion, index);
            if (entry is not QualifiedAce ace || ace.AceFlags.HasFlag(AceFlags.InheritOnly))
                continue;
            bool target = ace.SecurityIdentifier.Equals(owner);
            int mask = FileRightsMask(ace.AccessMask);
            if (ace.AceQualifier == AceQualifier.AccessDenied && mask != 0)
            {
                // A group or conditional inherited deny can precede the owner's inherited allow.
                if (entry.IsInherited)
                    deniedByInheritance |= mask & ~granted;
                else if (ace is CommonAce && !ace.IsCallback &&
                    (target || ace.SecurityIdentifier.IsWellKnown(WellKnownSidType.WorldSid) ||
                     ace.SecurityIdentifier.IsWellKnown(WellKnownSidType.WinCreatorOwnerRightsSid)))
                    throw new UnauthorizedAccessException("现有显式拒绝规则与完全控制权限冲突。");
            }
            else if (target && ace is CommonAce && !ace.IsCallback && ace.AceQualifier == AceQualifier.AccessAllowed)
                granted |= entry.IsInherited ? mask & ~deniedByInheritance : mask;
        }
        if (granted == fullControl) return false;

        // Scope the allow ACE to this object; VisitTree handles each selected descendant.
        var allow = new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, fullControl, owner, false, null);
        if (acl.BinaryLength + allow.BinaryLength > GenericAcl.MaxBinaryLength)
            throw new IOException("访问控制列表已满，无法添加完全控制权限。");
        acl.InsertAce(insertion, allow);
        // NTFS retains SE_DACL_AUTO_INHERITED on an update when both AI and AR are supplied.
        if (security.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclAutoInherited))
            security.SetFlags(security.ControlFlags | ControlFlags.DiscretionaryAclAutoInheritRequired);
        var updated = new byte[security.BinaryLength];
        security.GetBinaryForm(updated, 0);
        // SetSecurityInfo may walk children to propagate OTHER existing inheritable ACEs.
        // Set only this verified handle's DACL, retaining its inheritance/protection flags.
        int status = NtSetSecurityObject(file, daclInformation, updated);
        if (status < 0)
            throw new Win32Exception((int)RtlNtStatusToDosError(status));
        return true;
    }

    private static int FileRightsMask(int mask)
    {
        // FILE_GENERIC_READ / WRITE / EXECUTE also include their standard rights.
        if ((mask & 0x10000000) != 0) return (int)FileSystemRights.FullControl;
        if ((mask & unchecked((int)0x80000000)) != 0) mask |= 0x120089;
        if ((mask & 0x40000000) != 0) mask |= 0x120116;
        if ((mask & 0x20000000) != 0) mask |= 0x1200a0;
        return mask & (int)FileSystemRights.FullControl;
    }

    private static SafeFileHandle OpenForAccessRules(Func<uint, SafeFileHandle> open, HandleInformation info)
    {
        try { return OpenSame(open, ReadControl | WriteDac, info); }
        // A read-only handle still suffices to recognize an existing grant.
        catch (Win32Exception ex) when (ex.NativeErrorCode == 5) { return OpenSame(open, ReadControl, info); }
    }

    private sealed class DirectoryCursor(string path, SafeFileHandle handle) : IDisposable
    {
        public string Path { get; } = path;
        public SafeFileHandle Handle { get; } = handle;
        public IEnumerator<string> Names { get; } = ReadNames(handle).GetEnumerator();
        public void Dispose()
        {
            Names.Dispose();
            Handle.Dispose();
        }
    }

    private static IEnumerable<string> ReadNames(SafeFileHandle directory)
    {
        // FILE_FULL_DIR_INFO contains the name length at offset 60 and the UTF-16 name at 68.
        const int fileFullDirectoryInfo = 14;
        const int headerSize = 68;
        var buffer = new byte[16 * 1024];
        while (GetFileInformationByHandleEx(directory, fileFullDirectoryInfo, buffer, (uint)buffer.Length))
        {
            int offset = 0;
            while (true)
            {
                int next = BitConverter.ToInt32(buffer, offset);
                int length = BitConverter.ToInt32(buffer, offset + 60);
                int available = buffer.Length - offset;
                if (length <= 0 || (length & 1) != 0 || length > available - headerSize ||
                    (next != 0 && (next < headerSize + length || next > available - headerSize)))
                    throw new IOException("文件系统返回了无效的目录记录。");
                var name = MemoryMarshal.Cast<byte, char>(buffer.AsSpan(offset + headerSize, length)).ToString();
                if (name != "." && name != "..")
                    yield return name;
                if (next == 0)
                    break;
                offset += next;
            }
        }
        int error = Marshal.GetLastWin32Error();
        if (error != 18 && error != 38) // ERROR_NO_MORE_FILES / ERROR_HANDLE_EOF
            throw new Win32Exception(error);
    }

    private static HandleInformation Information(SafeFileHandle handle) =>
        GetFileInformationByHandle(handle, out var information) ? information : throw LastError();

    private static SafeFileHandle OpenForInspection(Func<uint, SafeFileHandle> open)
    {
        // WRITE_OWNER and READ_CONTROL are independent. A write-only grant is sufficient.
        try { return open(ReadControl | ReadAttributes); }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 5) { return open(ReadAttributes); }
    }

    private static SafeFileHandle OpenSame(Func<uint, SafeFileHandle> open, uint access, HandleInformation expected)
    {
        var handle = open(access | ReadAttributes);
        try
        {
            var actual = Information(handle);
            if (actual.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new Win32Exception(ErrorReparsePointEncountered);
            if (actual.VolumeSerial != expected.VolumeSerial || actual.IndexHigh != expected.IndexHigh ||
                actual.IndexLow != expected.IndexLow)
                throw new IOException("目录项在处理期间被替换。");
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static SafeFileHandle CheckHandle(SafeFileHandle result)
    {
        if (!result.IsInvalid)
            return result;
        var error = LastError();
        result.Dispose();
        throw error;
    }

    // NtOpenFile anchors a single component at the verified parent handle. An absolute
    // string reopen would let an intermediate junction redirect an elevated operation.
    private static SafeFileHandle OpenChild(SafeFileHandle directory, string name, uint access, bool ignoreCase)
    {
        if (name.Length is 0 or > 32767 || name is "." or ".." || name.AsSpan().ContainsAny("\\/:\0"))
            throw new IOException("目录项名称无效。");
        nint text = Marshal.StringToHGlobalUni(name);
        try
        {
            ushort size = (ushort)(name.Length * sizeof(char));
            var unicode = new UnicodeString { Length = size, MaximumLength = size, Buffer = text };
            nint stringPointer = Marshal.AllocHGlobal(Marshal.SizeOf<UnicodeString>());
            try
            {
                Marshal.StructureToPtr(unicode, stringPointer, false);
                var attributes = new ObjectAttributes
                {
                    Length = Marshal.SizeOf<ObjectAttributes>(), RootDirectory = directory.DangerousGetHandle(),
                    ObjectName = stringPointer, Attributes = 0x1000u | (ignoreCase ? 0x40u : 0u) // OBJ_DONT_REPARSE
                };
                const uint options = 0x00200000 | 0x00004000 | 0x20; // OPEN_REPARSE_POINT, BACKUP_INTENT, SYNCHRONOUS_IO_NONALERT
                int status = NtOpenFile(out var handle, access | 0x00100000, ref attributes, out _, ShareReadWrite, options);
                GC.KeepAlive(directory);
                if (status >= 0)
                    return handle;
                handle.Dispose();
                throw new Win32Exception((int)RtlNtStatusToDosError(status));
            }
            finally { Marshal.FreeHGlobal(stringPointer); }
        }
        finally { Marshal.FreeHGlobal(text); }
    }

    private static Win32Exception LastError() => new(Marshal.GetLastWin32Error());
    private const uint ReadAttributes = 0x80, Traverse = 0x20, ListDirectory = 1;
    private const uint WriteOwner = 0x80000, WriteDac = 0x40000, ReadControl = 0x20000, ShareReadWrite = 3;
    private const uint OpenFlags = 0x02200000; // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString { public ushort Length, MaximumLength; public nint Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectAttributes
    {
        public int Length;
        public nint RootDirectory, ObjectName;
        public uint Attributes;
        public nint SecurityDescriptor, SecurityQualityOfService;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock { public nint Status, Information; }
    [StructLayout(LayoutKind.Sequential)]
    private struct Luid { public uint LowPart; public int HighPart; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges { public uint Count; public Luid Luid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)]
    private struct HandleInformation
    {
        public FileAttributes Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        public uint VolumeSerial, SizeHigh, SizeLow, NumberOfLinks, IndexHigh, IndexLow;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(SafeAccessTokenHandle original, TokenAccessLevels access,
        nint attributes, int level, int type, out SafeAccessTokenHandle duplicate);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll,
        ref TokenPrivileges state, uint bufferLength, nint previousState, nint returnLength);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share, nint securityAttributes,
        uint disposition, uint flags, nint template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetFileType(SafeFileHandle file);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out HandleInformation info);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass,
        [Out] byte[] buffer, uint length);
    [DllImport("ntdll.dll")]
    private static extern int NtOpenFile(out SafeFileHandle handle, uint access, ref ObjectAttributes attributes,
        out IoStatusBlock ioStatus, uint share, uint options);
    [DllImport("ntdll.dll")]
    private static extern uint RtlNtStatusToDosError(int status);
    [DllImport("ntdll.dll")]
    private static extern int NtSetSecurityObject(SafeFileHandle file, uint securityInformation, byte[] descriptor);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(nint descriptor);
    [DllImport("advapi32.dll")]
    private static extern uint SetSecurityInfo(SafeFileHandle file, int objectType, uint securityInformation,
        byte[] owner, nint group, nint dacl, nint sacl);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle file, int objectType, uint securityInformation,
        out nint owner, nint group, nint dacl, nint sacl, out nint descriptor);
    [DllImport("kernel32.dll")]
    private static extern nint LocalFree(nint pointer);
}
