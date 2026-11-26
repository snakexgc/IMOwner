using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using IMOwner;

internal static class SkipReasons
{
    public static void Verify(string tree, string file, SecurityIdentifier owner)
    {
        string scratch = Directory.GetParent(tree)!.FullName;
        var target = Directory.CreateDirectory(Path.Combine(scratch, "junction-target"));
        string link = Path.Combine(scratch, "junction-link");
        // mklink /J creates a real NTFS junction without needing symlink privileges.
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            "/d /c mklink /J junction-link junction-target")
        {
            WorkingDirectory = scratch, UseShellExecute = false, CreateNoWindow = true
        };
        using var create = Process.Start(start)!;
        create.WaitForExit();
        if (create.ExitCode != 0) throw new IOException("Could not create the test junction.");
        try
        {
            var messages = new List<string>();
            string missing = Path.Combine(scratch, "missing");
            Ownership.Apply([tree, link, Path.Combine(link, "child"), missing], owner, true, messages.Add, default, out var all);
            if (all != new OwnershipResult(0, 1, 3, 2) || messages.Count != 3)
                throw new Exception($"Unexpected mixed result: {all}");
            CheckSummary(all, "已更改 0 项，失败 1 项，跳过 5 项。", "  已是目标所有者，跳过 3 项", "  路径含链接等重解析点，跳过 2 项");

            var probe = new FileInfo(Path.Combine(target.FullName, "probe.txt"));
            File.WriteAllText(probe.FullName, "outside the selected tree");
            string probeDacl = probe.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);
            try
            {
                Ownership.Apply([link, Path.Combine(link, probe.Name)], owner, true, messages.Add, default,
                    out var junctions, grantFullControl: true);
                if (junctions.ReparsePoints != 2 || junctions.AccessGranted != 0 || junctions.AccessAlreadyGranted != 0 ||
                    probe.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access) != probeDacl)
                    throw new Exception("Full-control processing followed a junction.");
            }
            finally { probe.Delete(); }

            messages.Clear();
            using var cancel = new CancellationTokenSource();
            OwnershipResult partial = default;
            try
            {
                Ownership.Apply([file, link, missing], owner, false, line =>
                {
                    messages.Add(line);
                    cancel.Cancel(); // The junction produces the first per-item message.
                }, cancel.Token, out partial);
                throw new Exception("Cancellation was ignored.");
            }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
            if (partial != new OwnershipResult(0, 0, 1, 1) || messages.Count != 1)
                throw new Exception($"Unexpected cancellation result: {partial}");
            CheckSummary(partial, "已更改 0 项，失败 0 项，跳过 2 项。", "  已是目标所有者，跳过 1 项", "  路径含链接等重解析点，跳过 1 项");

            messages.Clear();
            Ownership.Apply([file], owner, false, messages.Add, default, out var same);
            if (messages.Count != 0) throw new Exception("Per-file already-owned messages were emitted.");
            CheckSummary(same, "已更改 0 项，失败 0 项，跳过 1 项。", "  已是目标所有者，跳过 1 项");
            CheckSummary(default, "已更改 0 项，失败 0 项，跳过 0 项。");
            CheckSummary(new OwnershipResult(0, 0, 0, 123456), "已更改 0 项，失败 0 项，跳过 123456 项。", "  路径含链接等重解析点，跳过 123456 项");
            Console.WriteLine("Skip reasons and partial cancellation counts verified:");
            all.LogSummary(Console.WriteLine);
        }
        finally
        {
            Directory.Delete(link);
            target.Delete();
        }
    }

    private static void CheckSummary(OwnershipResult result, params string[] expected)
    {
        var lines = new List<string>();
        result.LogSummary(lines.Add);
        if (!lines.SequenceEqual(expected))
            throw new Exception($"Unexpected summary lines: {string.Join(" | ", lines)}");
    }
}
