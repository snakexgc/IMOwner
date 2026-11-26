using System.Diagnostics;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using IMOwner;

internal static class SmokeTests
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args is ["--hold", var file, var ready])
        {
            using var lease = File.Open(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            File.WriteAllText(ready, "ready");
            Thread.Sleep(TimeSpan.FromMinutes(2));
            return 0;
        }
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        var scratch = Directory.CreateTempSubdirectory("IMOwner-smoke-");
        try
        {
            string tree = Directory.CreateDirectory(Path.Combine(scratch.FullName, "目标 文件夹")).FullName;
            string nested = Directory.CreateDirectory(Path.Combine(tree, "子项")).FullName;
            string path = Path.Combine(nested, "带 空格 & 符号.txt");
            File.WriteAllText(path, "IMOwner");
            TestQueue(tree, path);
            QueuedTasks.Verify(scratch.FullName);
            TestOwners(tree, path);
            FullControlTests.Verify(scratch.FullName);
            TestLocks(tree, path, Path.Combine(scratch.FullName, "ready"));
            TestLiteralNames(scratch.FullName);
            Console.WriteLine("PASS");
            return 0;
        }
        finally { scratch.Delete(recursive: true); }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
        Console.WriteLine(message);
    }

    private static IEnumerable<Control> Children(Control parent) =>
        parent.Controls.Cast<Control>().SelectMany(control => new[] { control }.Concat(Children(control)));

    private static void TestQueue(string folder, string path)
    {
        using var form = new MainWindow(StartupAction.None, []);
        form.ShowInTaskbar = false;
        form.StartPosition = FormStartPosition.Manual;
        form.Location = new Point(-16000, -16000);
        form.Show();
        Application.DoEvents();
        var list = Children(form).OfType<ListView>().Single(view => view.AccessibleName == "目标列表");
        var drop = Children(form).OfType<Label>().Single(x => x.Text.Contains("拖到这里"));
        var data = new DataObject(DataFormats.FileDrop, new[] { path, folder, path });
        var dropEvent = new DragEventArgs(data, 0, 0, 0, DragDropEffects.Copy, DragDropEffects.None);
        typeof(Control).GetMethod("OnDragEnter", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(drop, [dropEvent]);
        Check(dropEvent.Effect == DragDropEffects.Copy, "GUI accepts an Explorer-format file drop");
        typeof(Control).GetMethod("OnDragDrop", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(drop, [dropEvent]);
        Check(list.Visible && list.Items.Count == 2 && !drop.Visible, "GUI queues mixed targets and ignores duplicates");
        var remove = Children(form).OfType<Button>().Single(x => x.Text == "移除选中");
        list.Items[0].Selected = true;
        remove.PerformClick();
        Check(list.Items.Count == 1 && (string)list.Items[0].Tag! == folder, "Removing a selection keeps the other target");
        TestOptionsLayout(form);
    }

    private static void TestOptionsLayout(Form form)
    {
        var controls = Children(form).ToArray();
        var recursive = controls.OfType<CheckBox>().Single(box => box.Text == "替换子容器和对象的所有者");
        var fullControl = controls.OfType<CheckBox>().Single(box => box.Text == "获取完全控制权");
        var help = controls.OfType<Label>().Single(label => label.Text.StartsWith("查看占用程序"));
        var apply = controls.OfType<Button>().Single(button => button.Text == "更改所有者");
        var unlock = controls.OfType<Button>().Single(button => button.Text == "查找并解除占用");
        var sidebar = controls.OfType<ScrollableControl>().Single(control => control.AutoScroll && control.Contains(recursive));
        using var large = new Font(recursive.Font.FontFamily, 16);
        form.Size = form.MinimumSize;
        foreach (var font in new[] { form.Font, large })
        {
            recursive.Font = fullControl.Font = help.Font = font;
            sidebar.AutoScrollPosition = Point.Empty;
            Application.DoEvents();
            const TextFormatFlags flags = TextFormatFlags.NoPadding | TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl;
            foreach (var checkbox in new[] { recursive, fullControl })
            {
                int captionWidth = checkbox.ClientSize.Width - checkbox.LogicalToDeviceUnits(18);
                int captionHeight = TextRenderer.MeasureText(checkbox.Text, font, new Size(captionWidth, int.MaxValue), flags).Height;
                Check(checkbox.Height >= captionHeight, $"Checkbox '{checkbox.Text}' fits at {font.SizeInPoints} pt");
            }
            int helpHeight = TextRenderer.MeasureText(help.Text, font, new Size(help.Width, int.MaxValue), flags).Height;
            Check(help.Height >= helpHeight, "Sidebar text has enough height at " + font.SizeInPoints + " pt");
            Check(fullControl.PointToScreen(Point.Empty).Y >= recursive.PointToScreen(new Point(0, recursive.Height)).Y &&
                apply.PointToScreen(Point.Empty).Y - fullControl.PointToScreen(new Point(0, fullControl.Height)).Y >= 6,
                "Full control appears between the recursion checkbox and the action button");
            sidebar.AutoScrollPosition = new Point(0, sidebar.VerticalScroll.Maximum);
            Application.DoEvents();
            Check(sidebar.RectangleToScreen(sidebar.ClientRectangle).Contains(unlock.RectangleToScreen(unlock.ClientRectangle)),
                "The last action is fully reachable in the minimum window");
        }
    }

    private static SecurityIdentifier GetOwner(string path)
    {
        FileSystemInfo entry = Directory.Exists(path) ? new DirectoryInfo(path) : new FileInfo(path);
        var security = entry is DirectoryInfo folder ? (FileSystemSecurity)folder.GetAccessControl(AccessControlSections.Owner)
            : ((FileInfo)entry).GetAccessControl(AccessControlSections.Owner);
        return (SecurityIdentifier)security.GetOwner(typeof(SecurityIdentifier))!;
    }

    private static void TestOwners(string tree, string path)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User!;
        Check(Ownership.ResolveOwner(identity.Name) == user && Ownership.ResolveOwner(user.Value) == user, "Account and SID resolve to the same owner");
        var messages = new List<string>();
        Ownership.Apply([tree], user, true, messages.Add, default, out var result);
        Check(result.Failed == 0 && result.Changed + result.Skipped == 3, $"Recursive ownership visits directory, subdirectory and file: {string.Join(" | ", messages)}");
        Ownership.Apply([Path.Combine(tree, "missing")], user, false, messages.Add, default, out result);
        Check(result.Failed == 1 && GetOwner(path) == user, "Missing ownership target reported");
        SkipReasons.Verify(tree, path, user);
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Console.WriteLine("SKIP cross-account ownership transition (requires elevation)");
            return;
        }
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        string dacl = new FileInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        try
        {
            Ownership.Apply([tree], admins, false, messages.Add, default, out result);
            Check(result.Failed == 0 && result.Changed == 1 && GetOwner(tree) == admins && GetOwner(path) == user, "Root-only change leaves child owner intact");
            Ownership.Apply([tree], admins, true, messages.Add, default, out result);
            Check(result.Failed == 0 && result.Changed == 2 && result.AlreadyOwned == 1 && result.Skipped == 1 && GetOwner(path) == admins, "Recursive change writes child owner");
            Check(new FileInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access) == dacl, "Ordinary child DACL preserved");
        }
        finally { Ownership.Apply([tree], user, true, messages.Add, default, out _); }
    }

    private static void TestLocks(string tree, string path, string marker)
    {
        var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var arg in new[] { "--hold", path, marker }) start.ArgumentList.Add(arg);
        using var child = Process.Start(start)!;
        try
        {
            Check(SpinWait.SpinUntil(() => File.Exists(marker), TimeSpan.FromSeconds(10)), "Disposable holder started");
            var scan = Locks.Scan([tree], default);
            var holder = scan.Holders.Single(x => x.Pid == child.Id);
            Check(holder.CanTerminate, "Folder scan identifies the ordinary child holding a nested file");
            Console.WriteLine(Locks.Terminate(holder));
            Check(child.WaitForExit(5000), "Selected disposable holder exited");
            using var reopened = File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            Check(reopened.Length > 0, "The file can be reopened exclusively");
        }
        finally { if (!child.HasExited) { child.Kill(); child.WaitForExit(); } }
    }

    private static void TestLiteralNames(string scratch)
    {
        string folder = Directory.CreateDirectory(Path.Combine(scratch, "literal")).FullName;
        string ordinary = Path.Combine(folder, "report");
        string dotted = @"\\?\" + ordinary + ".";
        string spaced = @"\\?\" + ordinary + " ";
        File.WriteAllText(ordinary, "plain");
        try
        {
            File.WriteAllText(dotted, "dot");
            File.WriteAllText(spaced, "space");
            Check(FilePaths.FullPath(ordinary + ".") == dotted && FilePaths.FullPath(ordinary + " ") == spaced,
                "Enumeration preserves distinct literal NTFS names");
            Check(Ownership.NormalizePath(dotted) == dotted && Ownership.NormalizePath(spaced) == spaced,
                "Ownership preserves the same literal components");
            TestLocks(folder, dotted, Path.Combine(scratch, "literal-ready"));
        }
        finally { File.Delete(dotted); File.Delete(spaced); }
    }
}
