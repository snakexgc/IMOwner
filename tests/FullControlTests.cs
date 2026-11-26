using System.Security.AccessControl;
using System.Security.Principal;
using IMOwner;

internal static class FullControlTests
{
    public static void Verify(string scratch)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User!;
        var service = new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null);
        var root = Directory.CreateDirectory(Path.Combine(scratch, "权限"));
        var child = root.CreateSubdirectory("继承");
        var leaf = new FileInfo(Path.Combine(child.FullName, "单独权限.txt"));
        File.WriteAllText(leaf.FullName, "test");
        var log = new List<string>();
        Ownership.Apply([root.FullName], user, true, log.Add, default, out var owners);
        Expect(owners.Failed == 0, "Could not set fixture ownership.");

        const InheritanceFlags children = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var rootAcl = new DirectorySecurity();
        rootAcl.SetAccessRuleProtection(true, false);
        rootAcl.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.Modify, children, PropagationFlags.None, AccessControlType.Allow));
        rootAcl.AddAccessRule(new FileSystemAccessRule(service, FileSystemRights.Read, children, PropagationFlags.None, AccessControlType.Allow));
        root.SetAccessControl(rootAcl);
        var leafAcl = new FileSecurity();
        leafAcl.SetAccessRuleProtection(true, false);
        leafAcl.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.ReadAndExecute | FileSystemRights.Delete, AccessControlType.Allow));
        leafAcl.AddAccessRule(new FileSystemAccessRule(service, FileSystemRights.Read, AccessControlType.Allow));
        leaf.SetAccessControl(leafAcl);

        static string Dacl(FileSystemSecurity acl) => acl.GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        string[] Snapshot() => [Dacl(root.GetAccessControl()), Dacl(child.GetAccessControl()), Dacl(leaf.GetAccessControl())];
        var original = Snapshot();
        Ownership.Apply([root.FullName], user, true, log.Add, default, out var ownerOnly);
        Expect(ownerOnly.Failed == 0 && ownerOnly.AccessGranted == 0 && Snapshot().SequenceEqual(original),
            "Owner-only processing changed a DACL.");

        Ownership.Apply([root.FullName], user, false, log.Add, default, out var rootOnly, grantFullControl: true);
        var selectedRoot = Snapshot();
        Expect(rootOnly.AccessGranted == 1 && rootOnly.AccessFailed == 0 && HasFullControl(root.GetAccessControl(), user) &&
            selectedRoot[1] == original[1] && selectedRoot[2] == original[2],
            "A root-only grant must affect only the selected folder.");

        Ownership.Apply([root.FullName], user, true, log.Add, default, out var recursive, grantFullControl: true);
        var childAcl = child.GetAccessControl();
        var fileAcl = leaf.GetAccessControl();
        Expect(recursive.AccessGranted == 2 && recursive.AccessAlreadyGranted == 1 && recursive.AccessFailed == 0 &&
            HasFullControl(childAcl, user) && HasFullControl(fileAcl, user), "Recursive grant missed a child.");
        Expect(!childAcl.AreAccessRulesProtected && fileAcl.AreAccessRulesProtected &&
            Rules(childAcl).Any(rule => rule.IsInherited && rule.IdentityReference.Equals(service)) &&
            Rules(fileAcl).Any(rule => !rule.IsInherited && rule.IdentityReference.Equals(service)),
            "Grant changed another account's allow entries or DACL protection.");
        File.AppendAllText(leaf.FullName, " writable");
        var granted = Snapshot();
        Ownership.Apply([root.FullName], user, true, log.Add, default, out var repeated, grantFullControl: true);
        Expect(repeated.AccessGranted == 0 && repeated.AccessAlreadyGranted == 3 && repeated.AccessFailed == 0 &&
            Snapshot().SequenceEqual(granted), "Repeated grant changed an existing full-control DACL.");

        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            var group = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            try
            {
                Ownership.Apply([leaf.FullName], group, false, log.Add, default, out var other, grantFullControl: true);
                var security = leaf.GetAccessControl();
                Expect(other.Changed == 1 && other.AccessGranted == 1 && other.AccessFailed == 0 &&
                    group.Equals(security.GetOwner(typeof(SecurityIdentifier))) && HasFullControl(security, group),
                    "Full control was not granted to the newly selected owner SID.");
            }
            finally { Ownership.Apply([leaf.FullName], user, false, log.Add, default, out _); }
        }
        else Console.WriteLine("SKIP granting full control to a different owner (requires elevation)");

        fileAcl = leaf.GetAccessControl();
        fileAcl.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.WriteData, AccessControlType.Deny));
        leaf.SetAccessControl(fileAcl);
        string denied = Dacl(leaf.GetAccessControl());
        log.Clear();
        Ownership.Apply([leaf.FullName], user, false, log.Add, default, out var conflict, grantFullControl: true);
        Expect(conflict.Failed == 0 && conflict.AccessFailed == 1 && conflict.AccessGranted == 0 &&
            log.Any(line => line.Contains(leaf.FullName) && line.Contains("拒绝")) && denied == Dacl(leaf.GetAccessControl()),
            "An explicit deny must be preserved and reported.");
        conflict.LogSummary(log.Add);
        Expect(log.Any(line => line.Contains("授权失败 1 项")), "Missing access failure count in the summary.");

        var inheritFolder = root.CreateSubdirectory("完全控制继承源");
        var inheritable = inheritFolder.GetAccessControl();
        inheritable.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, children,
            PropagationFlags.None, AccessControlType.Allow));
        inheritFolder.SetAccessControl(inheritable);
        var inheritedFile = new FileInfo(Path.Combine(inheritFolder.FullName, "继承完全控制.txt"));
        File.WriteAllText(inheritedFile.FullName, "inherited");
        var inheritedAcl = inheritedFile.GetAccessControl(AccessControlSections.Access);
        Expect(Rules(inheritedAcl).All(rule => rule.IsInherited) && HasFullControl(inheritedAcl, user),
            "Fixture does not have full control through inheritance.");
        Ownership.Apply([inheritedFile.FullName], user, false, log.Add, default, out var inherited, grantFullControl: true);
        Expect(inherited.AccessAlreadyGranted == 1 && inherited.AccessGranted == 0 && inherited.AccessFailed == 0 &&
            inheritedFile.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm()
                .SequenceEqual(inheritedAcl.GetSecurityDescriptorBinaryForm()), "Inherited full control was unnecessarily rewritten.");
        Console.WriteLine("Verified opt-in full control, recursive scope, preserved ACLs, repeated grants and explicit denies.");
    }

    private static IEnumerable<FileSystemAccessRule> Rules(FileSystemSecurity acl) =>
        acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>();

    private static bool HasFullControl(FileSystemSecurity acl, SecurityIdentifier sid) =>
        Rules(acl).Any(rule => rule.IdentityReference.Equals(sid) && rule.AccessControlType == AccessControlType.Allow &&
            !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) &&
            (rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl);

    private static void Expect(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
