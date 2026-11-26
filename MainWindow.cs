using System.Security.Principal;

namespace IMOwner;

internal sealed record FileJob(int Number, StartupAction Action, string[] Paths, string Owner, string OwnerLabel,
    bool Recursive, bool GrantFullControl)
{
    internal string Name => Action switch
    {
        StartupAction.Take when GrantFullControl => "获取所有权和完全控制权",
        StartupAction.Take => "获取所有权",
        _ => "解除占用"
    };
    internal string Target => Paths.Length == 1 ? Paths[0] : $"{Paths[0]} 等 {Paths.Length} 个目标";
}

internal sealed class MainWindow : Form
{
    private readonly ListView targets = new()
    {
        Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true,
        HideSelection = false, BorderStyle = BorderStyle.None, AccessibleName = "目标列表",
        ShowItemToolTips = true, UseCompatibleStateImageBehavior = false
    };
    private readonly HashSet<string> knownPaths = new(StringComparer.Ordinal);
    private readonly Label targetHeading = Ui.Label("目标项目", heading: true);
    private readonly Label state = Ui.Label("就绪");
    private readonly Label empty = Ui.Label("将文件或文件夹拖到这里");
    private readonly Button addFile = Ui.Button("添加文件");
    private readonly Button addFolder = Ui.Button("添加文件夹");
    private readonly Button remove = Ui.Button("移除选中");
    private readonly Button apply = Ui.Button("更改所有者", primary: true);
    private readonly Button unlock = Ui.Button("查找并解除占用");
    private readonly Button shell = Ui.Button("资源管理器菜单");
    private readonly Button cancel = Ui.Button("取消操作");
    private readonly ComboBox owner = new() { Dock = DockStyle.Top, AccessibleName = "新所有者" };
    private readonly CheckBox recursive = new WrappingCheckBox { Text = "替换子容器和对象的所有者", Checked = true, AutoSize = true };
    private readonly CheckBox fullControl = new WrappingCheckBox
    {
        Text = "获取完全控制权", AutoSize = true, AccessibleDescription = "更改所有者后，为所选的新所有者授予完全控制权。"
    };
    private readonly ListBox history = new()
    {
        Dock = DockStyle.Fill, BorderStyle = BorderStyle.None, HorizontalScrollbar = true,
        IntegralHeight = false, AccessibleName = "操作记录", SelectionMode = SelectionMode.MultiExtended
    };
    private readonly System.Windows.Forms.Timer logTimer = new() { Interval = 150 };
    private readonly Queue<string> pending = new();
    private readonly Queue<FileJob> waiting = new();
    private readonly TabPage jobsPage = new("任务队列");
    private readonly ListView jobs = new()
    {
        Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, ShowItemToolTips = true,
        BorderStyle = BorderStyle.None, AccessibleName = "任务队列", HideSelection = false
    };
    private readonly CancellationTokenSource lifetime = new();
    private readonly string currentSid;
    private readonly string currentAccount;
    private int discarded;
    private int lastJobNumber;
    private FileJob? running;
    private LocksWindow? locksDialog;
    private CancellationTokenSource? active;
    private bool shown;
    private bool confirmingExit;
    private bool closing;

    internal MainWindow(StartupAction action, string[] initial)
    {
        using var identity = WindowsIdentity.GetCurrent();
        currentSid = identity.User!.Value;
        currentAccount = identity.Name;
        Ui.Window(this, "IMOwner · 文件所有权与占用管理", new Size(980, 625), new Size(850, 560));
        var root = Ui.Rows(62, -100, 10, 123, 32);
        root.Padding = new Padding(20, 4, 20, 6);
        Controls.Add(root);
        root.Controls.Add(Ui.Pair(Ui.Label("文件所有权与占用管理", title: true), shell), 0, 0);

        var workspace = new TableLayoutPanel { ColumnCount = 2, RowCount = 1, Dock = DockStyle.Fill, Margin = Padding.Empty };
        workspace.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        workspace.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 310));
        root.Controls.Add(workspace, 0, 1);
        var queue = Ui.Rows(38, 43, -100);
        queue.BackColor = Ui.Surface;
        queue.Padding = new Padding(14, 6, 14, 12);
        queue.Margin = new Padding(0, 0, 10, 0);
        queue.Controls.Add(targetHeading, 0, 0);
        queue.Controls.Add(Ui.Actions(addFile, addFolder, remove), 0, 1);
        var dropZone = new Panel { Dock = DockStyle.Fill, BackColor = Ui.Canvas, Margin = Padding.Empty };
        targets.Columns.Add("名称", 170);
        targets.Columns.Add("所在位置", 300);
        targets.Columns.Add("类型", 68);
        targets.Resize += (_, _) => ResizeColumns();
        empty.TextAlign = ContentAlignment.MiddleCenter;
        empty.Font = targetHeading.Font;
        empty.AccessibleName = empty.Text;
        empty.Paint += (_, e) =>
        {
            var margin = empty.LogicalToDeviceUnits(7);
            var border = Rectangle.Inflate(empty.ClientRectangle, -margin, -margin);
            if (border.Width <= 0 || border.Height <= 0) return;
            using var pen = new Pen(SystemColors.ControlDark) { DashStyle = System.Drawing.Drawing2D.DashStyle.Dash };
            e.Graphics.DrawRectangle(pen, border);
        };
        dropZone.Controls.Add(targets);
        dropZone.Controls.Add(empty);
        empty.BringToFront();
        queue.Controls.Add(dropZone, 0, 2);
        workspace.Controls.Add(queue, 0, 0);

        var side = new Panel { Dock = DockStyle.Fill, AutoScroll = true, BackColor = Ui.Surface, Margin = Padding.Empty };
        var options = Ui.Rows(0, 0, 0, 0, 0, 0, 1, 0, 0, 0);
        options.Dock = DockStyle.Top;
        options.AutoSize = true;
        options.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        options.Padding = new Padding(16, 10, 16, 12);
        void AddOption(Control control, int row, int gapBelow, int gapAbove = 0)
        {
            if (control is Label label) label.AutoSize = true;
            control.Dock = control is Button ? DockStyle.None : DockStyle.Top;
            control.Margin = new Padding(0, gapAbove, 0, gapBelow);
            options.Controls.Add(control, 0, row);
        }
        AddOption(Ui.Label("所有权", heading: true), 0, 5);
        AddOption(Ui.Label("新所有者（账户、组或 SID）"), 1, 4);
        owner.Items.AddRange(new object[] { $"当前用户 · {currentAccount}", "Administrators · 本机管理员组" });
        owner.SelectedIndex = 0;
        AddOption(owner, 2, 8);
        AddOption(recursive, 3, 4);
        AddOption(fullControl, 4, 10);
        AddOption(apply, 5, 16);
        options.Controls.Add(new Panel { Dock = DockStyle.Fill, BackColor = SystemColors.ControlLight, Margin = Padding.Empty }, 0, 6);
        AddOption(Ui.Label("文件占用", heading: true), 7, 5, gapAbove: 12);
        AddOption(Ui.Label("查看占用程序，选择要关闭的进程。"), 8, 8);
        AddOption(unlock, 9, 0);
        bool scrollLayoutQueued = false;
        options.SizeChanged += (_, _) =>
        {
            side.AutoScrollMinSize = new Size(0, options.Height);
            if (!side.IsHandleCreated || side.Disposing || scrollLayoutQueued) return;
            // The vertical scrollbar can narrow the table and wrap its text again.
            // Refresh the scroll range after that layout pass has finished.
            scrollLayoutQueued = true;
            side.BeginInvoke(() =>
            {
                scrollLayoutQueued = false;
                if (!side.IsDisposed) side.PerformLayout();
            });
        };
        side.Controls.Add(options);
        workspace.Controls.Add(side, 1, 0);

        var activity = new TabControl { Dock = DockStyle.Fill, Margin = Padding.Empty };
        var logPage = new TabPage("操作记录") { BackColor = Ui.Surface, Padding = new Padding(8, 4, 8, 4) };
        logPage.Controls.Add(history);
        jobs.Columns.Add("状态", 90);
        jobs.Columns.Add("任务", 160);
        jobs.Columns.Add("目标", 540);
        jobs.Resize += (_, _) => jobs.Columns[2].Width = Math.Max(160,
            jobs.ClientSize.Width - jobs.Columns[0].Width - jobs.Columns[1].Width - 8);
        jobsPage.Controls.Add(jobs);
        activity.TabPages.Add(logPage);
        activity.TabPages.Add(jobsPage);
        root.Controls.Add(activity, 0, 3);
        root.Controls.Add(Ui.Pair(state, cancel), 0, 4);
        cancel.Padding = Padding.Empty;
        cancel.Visible = false;

        AttachDrop(this);
        AttachDrop(targets);
        AttachDrop(empty);
        addFile.Click += (_, _) =>
        {
            using var dialog = new OpenFileDialog { Multiselect = true, Title = "添加文件", DereferenceLinks = false };
            if (dialog.ShowDialog(this) == DialogResult.OK) AddPaths(dialog.FileNames);
        };
        addFolder.Click += (_, _) =>
        {
            using var dialog = new FolderBrowserDialog { Multiselect = true, ShowNewFolderButton = false, Description = "添加文件夹", UseDescriptionForTitle = true };
            if (dialog.ShowDialog(this) == DialogResult.OK) AddPaths(dialog.SelectedPaths);
        };
        remove.Click += (_, _) => RemoveSelected();
        targets.SelectedIndexChanged += (_, _) => remove.Enabled = !closing && targets.SelectedItems.Count > 0;
        targets.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Delete) { RemoveSelected(); e.Handled = true; }
            if (e.Control && e.KeyCode == Keys.A)
            {
                foreach (ListViewItem item in targets.Items) item.Selected = true;
                e.SuppressKeyPress = true;
            }
        };
        apply.Click += (_, _) => QueueManualTask(StartupAction.Take);
        unlock.Click += (_, _) => QueueManualTask(StartupAction.Unlock);
        cancel.Click += (_, _) => RequestCancellation();
        shell.Click += (_, _) => ShowMenuSettings();
        history.KeyDown += (_, e) =>
        {
            if (e.Control && e.KeyCode == Keys.C && history.SelectedItems.Count > 0)
            {
                try { Clipboard.SetText(string.Join(Environment.NewLine, history.SelectedItems.Cast<string>())); }
                catch (System.Runtime.InteropServices.ExternalException ex) { state.Text = ex.Message; }
                e.Handled = true;
            }
        };
        logTimer.Tick += async (_, _) =>
        {
            FlushLog();
            if (!closing && !confirmingExit && running == null && waiting.Count > 0 && CanFocus) await RunNextAsync();
        };
        FormClosing += OnWindowClosing;
        Disposed += ReleaseResources;
        // Insert the creating process's request before the IPC listener can deliver another.
        if (initial.Length > 0)
        {
            _ = Handle; // Background type lookups post their UI updates through this handle.
            AddPaths(initial);
        }
        if (action != StartupAction.None) QueueShellTask(action, initial);
        Shown += (_, _) =>
        {
            shown = true;
            logTimer.Start();
        };
        UpdateControls();
    }

    private void ReleaseResources(object? sender, EventArgs e)
    {
        Disposed -= ReleaseResources;
        logTimer.Dispose();
        lifetime.Cancel();
        lifetime.Dispose();
    }

    private void ResizeColumns()
    {
        if (targets.Columns.Count != 3) return;
        int width = targets.ClientSize.Width;
        targets.Columns[2].Width = LogicalToDeviceUnits(64);
        targets.Columns[0].Width = Math.Max(LogicalToDeviceUnits(110), width / 3);
        targets.Columns[1].Width = Math.Max(LogicalToDeviceUnits(100), width - targets.Columns[0].Width - targets.Columns[2].Width - 6);
    }

    private void AttachDrop(Control control)
    {
        control.AllowDrop = true;
        control.DragEnter += (_, e) => e.Effect = !closing && e.Data?.GetDataPresent(DataFormats.FileDrop) == true
            && (e.AllowedEffect & DragDropEffects.Copy) != 0 ? DragDropEffects.Copy : DragDropEffects.None;
        control.DragDrop += (_, e) =>
        {
            if (!closing && e.Data?.GetData(DataFormats.FileDrop) is string[] paths) AddPaths(paths);
        };
    }

    private void AddPaths(IEnumerable<string> paths)
    {
        var added = new List<(ListViewItem Item, string Path)>();
        targets.BeginUpdate();
        try
        {
            foreach (var raw in paths)
            {
                try
                {
                    var path = FilePaths.FullPath(raw);
                    if (!knownPaths.Add(path)) continue;
                    var name = Path.GetFileName(path);
                    var item = targets.Items.Add(new ListViewItem(new[] { name.Length == 0 ? path : name, Path.GetDirectoryName(path) ?? path, "…" })
                        { Tag = path, ToolTipText = path });
                    added.Add((item, path));
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException)
                { WriteLog($"无法添加 {raw} · {ex.Message}"); }
            }
        }
        finally { targets.EndUpdate(); }
        UpdateControls();
        if (added.Count > 0) _ = ReadTypesAsync(added, lifetime.Token);
    }

    private async Task ReadTypesAsync(List<(ListViewItem Item, string Path)> entries, CancellationToken token)
    {
        var kinds = await Task.Run(() =>
        {
            var result = new List<string>(entries.Count);
            foreach (var entry in entries)
            {
                if (token.IsCancellationRequested) break;
                try { result.Add(File.GetAttributes(entry.Path).HasFlag(FileAttributes.Directory) ? "文件夹" : "文件"); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
                { result.Add("待检查"); }
            }
            return result;
        }).ConfigureAwait(false);
        if (token.IsCancellationRequested) return;
        try
        {
            await InvokeAsync(() =>
            {
                if (Disposing || IsDisposed) return;
                for (int i = 0; i < kinds.Count; i++)
                    if (entries[i].Item.ListView == targets) entries[i].Item.SubItems[2].Text = kinds[i];
            }, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (InvalidOperationException) when (token.IsCancellationRequested || Disposing || IsDisposed) { }
    }

    private void RemoveSelected()
    {
        if (closing) return;
        foreach (var item in targets.SelectedItems.Cast<ListViewItem>().ToArray())
        {
            knownPaths.Remove((string)item.Tag!);
            targets.Items.Remove(item);
        }
        UpdateControls();
    }

    private string[] Paths() => targets.Items.Cast<ListViewItem>().Select(item => (string)item.Tag!).ToArray();

    private void UpdateControls()
    {
        int count = targets.Items.Count;
        targetHeading.Text = count == 0 ? "目标项目" : $"目标项目  ({count})";
        empty.Visible = count == 0;
        targets.Visible = count > 0;
        apply.Enabled = unlock.Enabled = !closing && count > 0;
        fullControl.Enabled = recursive.Enabled = owner.Enabled = shell.Enabled = addFile.Enabled = addFolder.Enabled = !closing;
        remove.Enabled = !closing && targets.SelectedItems.Count > 0;
        cancel.Visible = active != null;
        cancel.Enabled = active is { IsCancellationRequested: false };
    }

    // Runs on the UI thread. A successful return acknowledges acceptance, not task completion.
    internal bool AcceptLaunch(StartupAction action, string[] paths)
    {
        if (closing || confirmingExit || Disposing || IsDisposed) return false;
        bool reveal = action == StartupAction.None || (running == null && waiting.Count == 0);
        if (action == StartupAction.None) AddPaths(paths);
        else QueueShellTask(action, paths);
        if (shown && reveal)
        {
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            var front = OwnedForms.LastOrDefault(form => form.Visible && form.CanFocus);
            if (front != null) front.Activate();
            else if (CanFocus) Activate();
        }
        return true;
    }

    private void QueueShellTask(StartupAction action, string[] paths) =>
        Enqueue(action, paths, currentSid, currentAccount, recurse: true, grantFullControl: false);

    private void QueueManualTask(StartupAction action)
    {
        var label = owner.Text.Trim();
        var account = label == owner.GetItemText(owner.Items[0]) ? currentSid :
            label == owner.GetItemText(owner.Items[1]) ? "S-1-5-32-544" : label;
        Enqueue(action, Paths(), account, label, recursive.Checked, action == StartupAction.Take && fullControl.Checked);
    }

    private void Enqueue(StartupAction action, string[] paths, string account, string label, bool recurse, bool grantFullControl)
    {
        if (closing || paths.Length == 0) return;
        var job = new FileJob(++lastJobNumber, action, (string[])paths.Clone(), account, label, recurse, grantFullControl);
        waiting.Enqueue(job);
        jobs.Items.Add(new ListViewItem(new[] { "等待中", $"#{job.Number} {job.Name}", job.Target })
            { Tag = job, ToolTipText = string.Join(Environment.NewLine, job.Paths.Take(8)) });
        UpdateQueueTitle();
        WriteLog($"任务 #{job.Number} 已排队 · {job.Name} · {job.Target}");
    }

    private void UpdateQueueTitle() => jobsPage.Text = waiting.Count > 0
        ? $"任务队列（等待 {waiting.Count}）" : running != null ? "任务队列（处理中）" : "任务队列";

    private async Task RunNextAsync()
    {
        var job = waiting.Dequeue();
        running = job;
        jobs.Items[0].Text = "处理中";
        UpdateQueueTitle();
        WriteLog($"开始任务 #{job.Number} · {job.Name} · {job.Target}");
        FlushLog();
        try
        {
            if (job.Action == StartupAction.Take) await TakeOwnershipAsync(job);
            else
            {
                state.Text = $"正在检查占用 · {job.Target}";
                using var dialog = new LocksWindow(job.Paths, WriteLog);
                dialog.Text = $"解除文件占用 · {job.Target}";
                locksDialog = dialog;
                dialog.ShowDialog(this);
                state.Text = $"已结束占用检查 · {job.Target}";
            }
        }
        catch (Exception ex)
        {
            state.Text = $"任务 #{job.Number} 失败";
            WriteLog($"{state.Text} · {ex.Message}");
        }
        finally
        {
            locksDialog = null;
            running = null;
            jobs.Items.RemoveAt(0);
            UpdateQueueTitle();
            FlushLog();
            UpdateControls();
            if (closing) BeginInvoke(Close);
        }
    }

    private void OnWindowClosing(object? sender, FormClosingEventArgs e)
    {
        if (confirmingExit) { e.Cancel = true; return; }
        if (!closing)
        {
            if (waiting.Count > 0 && e.CloseReason == CloseReason.UserClosing)
            {
                confirmingExit = true;
                try
                {
                    if (MessageBox.Show(this, $"还有 {waiting.Count} 个任务在排队。退出将清除等待任务，并取消正在进行的操作。是否退出？",
                        "退出 IMOwner", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    { e.Cancel = true; return; }
                }
                finally { confirmingExit = false; }
            }
            closing = true;
            waiting.Clear();
            UpdateControls();
        }
        if (running == null) return;
        e.Cancel = true;
        if (active != null) RequestCancellation();
        if (locksDialog is { IsDisposed: false }) locksDialog.Close();
    }

    private void RequestCancellation()
    {
        active?.Cancel();
        cancel.Enabled = false;
        state.Text = "正在取消，已完成的更改会保留…";
    }

    private async Task TakeOwnershipAsync(FileJob job)
    {
        active = new CancellationTokenSource();
        UpdateControls();
        state.Text = "正在解析目标账户…";
        try
        {
            var sid = await Task.Run(() => Ownership.ResolveOwner(job.Owner), active.Token);
            active.Token.ThrowIfCancellationRequested();
            using var identity = WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                var scope = job.Recursive ? "以下项目及其子项" : "以下项目本身";
                var explanation = $"将更改{scope}的所有者" + (job.GrantFullControl ? "，并授予新所有者完全控制权。" : "。");
                using var confirmation = new ConfirmWindow("确认更改所有者", $"新所有者：{job.OwnerLabel}  ({sid.Value})",
                    explanation, job.Paths, job.GrantFullControl ? "更改并授权" : "更改所有者");
                if (confirmation.ShowDialog(this) != DialogResult.OK) { state.Text = $"任务 #{job.Number} 已取消"; WriteLog(state.Text); return; }
            }
            state.Text = "正在更改所有者，请留意 Windows 授权或确认窗口…";
            WriteLog($"更改所有者 · {job.Paths.Length} 个目标 · {sid.Value} · {(job.Recursive ? "包含子项" : "仅目标本身")}" +
                (job.GrantFullControl ? " · 授予新所有者完全控制权" : ""));
            int result = await OwnerRunner.RunAsync(job.Paths, sid.Value, job.Recursive, WriteLog, active.Token, job.GrantFullControl);
            state.Text = result switch { 0 => "操作已完成，详情见操作记录", 2 => "操作已取消", _ => "操作未完全完成，详情见操作记录" };
        }
        catch (OperationCanceledException) { state.Text = $"任务 #{job.Number} 已取消"; WriteLog(state.Text); }
        catch (Exception ex)
        {
            WriteLog(ex.Message);
            state.Text = "更改所有者失败，详情见操作记录";
            if (!closing) MessageBox.Show(this, ex.Message, "更改所有者失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            FlushLog();
            active.Dispose();
            active = null;
            UpdateControls();
        }
    }

    private void ShowMenuSettings()
    {
        try
        {
            bool installed = ShellMenu.IsInstalled();
            var menu = new ContextMenuStrip();
            menu.Items.Add(installed ? "更新右键菜单" : "启用右键菜单", null, (_, _) => SetMenu(true));
            menu.Items.Add("移除右键菜单", null, (_, _) => SetMenu(false)).Enabled = ShellMenu.HasEntries();
            menu.Closed += (_, _) => BeginInvoke(menu.Dispose);
            menu.Show(shell, new Point(0, shell.Height));
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "读取菜单设置失败"); }
    }

    private void SetMenu(bool install)
    {
        try
        {
            if (install) ShellMenu.Install(); else ShellMenu.Remove();
            state.Text = install ? "已启用右键菜单。Windows 11 可在“显示更多选项”中使用。" : "已移除右键菜单";
            WriteLog(state.Text);
        }
        catch (Exception ex) { WriteLog(ex.Message); MessageBox.Show(this, ex.Message, "更新右键菜单失败"); }
    }

    private void WriteLog(string line)
    {
        lock (pending)
        {
            if (pending.Count >= 1500) { pending.Dequeue(); discarded++; }
            pending.Enqueue(line);
        }
    }

    private void FlushLog()
    {
        lock (pending)
        {
            if (pending.Count == 0) return;
            history.BeginUpdate();
            if (discarded > 0) history.Items.Add($"… 已省略 {discarded} 条较早的记录");
            discarded = 0;
            while (pending.TryDequeue(out var line)) history.Items.Add(line);
            while (history.Items.Count > 2000) history.Items.RemoveAt(0);
            history.TopIndex = history.Items.Count - 1;
            history.EndUpdate();
        }
    }
}
