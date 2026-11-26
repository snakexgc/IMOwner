using System.Reflection;
using System.Security.Principal;
using IMOwner;

internal static class QueuedTasks
{
    public static void Verify(string scratch)
    {
        using var form = new MainWindow(StartupAction.None, [])
        {
            ShowInTaskbar = false, StartPosition = FormStartPosition.Manual, Location = new Point(-16000, -16000)
        };
        Exception? error = null;
        form.Shown += (_, _) =>
        {
            try { CheckSubmissions(form, scratch); }
            catch (Exception ex) { error = ex; }
            finally
            {
                // Clear the pending jobs in this same UI event, before the scheduler timer can tick.
                var shutdown = new FormClosingEventArgs(CloseReason.ApplicationExitCall, false);
                typeof(Form).GetMethod("OnFormClosing", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(form, [shutdown]);
                if (shutdown.Cancel || form.AcceptLaunch(StartupAction.None, [scratch]))
                    error ??= new InvalidOperationException("The window failed to stop accepting requests on shutdown.");
                form.Close();
            }
        };
        ThreadExceptionEventHandler onThreadError = (_, args) => error ??= args.Exception;
        Application.ThreadException += onThreadError;
        try { Application.Run(form); }
        finally { Application.ThreadException -= onThreadError; }
        if (error != null) throw new InvalidOperationException("Testing queued file actions failed.", error);
        Console.WriteLine("Queued shell ownership, shell unlock and manual ownership keep independent FIFO snapshots.");
    }

    private static void CheckSubmissions(MainWindow form, string scratch)
    {
        var folder = Directory.CreateDirectory(Path.Combine(scratch, "任务队列"));
        string CreateFile(string name)
        {
            var path = Path.Combine(folder.FullName, name);
            File.WriteAllText(path, name);
            return path;
        }

        string manual = CreateFile("手动提交.txt");
        string shellFile = CreateFile("资源管理器所有者.txt");
        string shellFolder = Directory.CreateDirectory(Path.Combine(folder.FullName, "右键目录")).FullName;
        string unlock = CreateFile("查找占用.txt");
        string later = CreateFile("稍后添加.txt");

        var controls = Descendants(form).ToArray();
        var staged = controls.OfType<ListView>().Single(view => view.AccessibleName == "目标列表");
        var queue = controls.OfType<ListView>().Single(view => view.AccessibleName == "任务队列");
        var owner = controls.OfType<ComboBox>().Single(box => box.AccessibleName == "新所有者");
        var recursive = controls.OfType<CheckBox>().Single(box => box.Text == "替换子容器和对象的所有者");
        var fullControl = controls.OfType<CheckBox>().Single(box => box.Text == "获取完全控制权");
        var submit = controls.OfType<Button>().Single(button => button.Text == "更改所有者");

        Drop(form, manual);
        const string customOwner = "S-1-5-19";
        owner.Text = customOwner;
        recursive.Checked = false;
        Expect(!fullControl.Checked, "Granting full control should be opt-in.");
        fullControl.Checked = true;
        string[] takeArguments = [shellFile, shellFolder];
        string[] unlockArguments = [unlock];
        Expect(form.AcceptLaunch(StartupAction.Take, takeArguments), "Shell ownership launch was rejected.");
        Expect(form.AcceptLaunch(StartupAction.Unlock, unlockArguments), "Shell unlock launch was rejected.");
        takeArguments[1] = later;
        unlockArguments[0] = later;
        Expect(staged.Items.Cast<ListViewItem>().Select(item => item.Tag).SequenceEqual([manual]),
            "Incoming shell requests modified the manually staged targets.");
        Expect(submit.Enabled, "The staged selection cannot be queued while shell work is pending.");
        submit.PerformClick();

        owner.SelectedIndex = 0;
        recursive.Checked = true;
        fullControl.Checked = false;
        Drop(form, later);
        FileJob[] jobs = queue.Items.Cast<ListViewItem>().Select(item => (FileJob)item.Tag!).ToArray();
        Expect(jobs.Length == 3 && jobs[0].Number < jobs[1].Number && jobs[1].Number < jobs[2].Number,
            "The three submissions are missing or out of FIFO order.");
        using var identity = WindowsIdentity.GetCurrent();
        Expect(jobs[0].Action == StartupAction.Take && jobs[0].Paths.SequenceEqual([shellFile, shellFolder]) &&
            jobs[0].Owner == identity.User!.Value && jobs[0].Recursive && !jobs[0].GrantFullControl,
            "Shell ownership must retain its own selection and recursive current-user defaults.");
        Expect(jobs[1].Action == StartupAction.Unlock && jobs[1].Paths.SequenceEqual([unlock]) && !jobs[1].GrantFullControl,
            "Shell unlock must retain only its original selection.");
        Expect(jobs[2].Action == StartupAction.Take && jobs[2].Paths.SequenceEqual([manual]) &&
            jobs[2].Owner == customOwner && jobs[2].OwnerLabel.Contains(customOwner, StringComparison.Ordinal) &&
            !jobs[2].Recursive && jobs[2].GrantFullControl,
            "The manual ownership submission lost its original targets, account or permission settings.");
    }

    private static void Drop(Control control, string path)
    {
        var data = new DataObject(DataFormats.FileDrop, new[] { path });
        var args = new DragEventArgs(data, 0, 0, 0, DragDropEffects.Copy, DragDropEffects.None);
        typeof(Control).GetMethod("OnDragDrop", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(control, [args]);
    }

    private static IEnumerable<Control> Descendants(Control parent) =>
        parent.Controls.Cast<Control>().SelectMany(control => new[] { control }.Concat(Descendants(control)));

    private static void Expect(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
