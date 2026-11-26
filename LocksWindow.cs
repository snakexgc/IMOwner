namespace IMOwner;

internal sealed class LocksWindow : Form
{
    private readonly string[] paths;
    private readonly Action<string> log;
    private readonly Label status = Ui.Label("正在查找占用程序…");
    private readonly ListView holders = new()
    {
        Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, HideSelection = false,
        MultiSelect = true, AccessibleName = "占用程序", ShowItemToolTips = true
    };
    private readonly TextBox details = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
        AccessibleName = "扫描与操作详情", BorderStyle = BorderStyle.FixedSingle
    };
    private readonly Button refresh = Ui.Button("重新扫描");
    private readonly Button closeApp = Ui.Button("请求正常关闭", primary: true);
    private readonly Button terminate = Ui.Button("结束进程");
    private readonly Button dismiss = Ui.Button("返回");
    private CancellationTokenSource? active;
    private bool closing;

    internal LocksWindow(string[] paths, Action<string> log)
    {
        this.paths = paths;
        this.log = log;
        Ui.Window(this, "解除文件占用 · IMOwner", new Size(820, 480), new Size(700, 380));
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = false;
        var layout = Ui.Rows(46, 35, -100, 8, 64, 10, 40);
        layout.Padding = new Padding(16, 6, 16, 12);
        Controls.Add(layout);
        layout.Controls.Add(Ui.Pair(Ui.Label("占用程序", heading: true), refresh), 0, 0);
        layout.Controls.Add(status, 0, 1);
        holders.Columns.Add("程序", 180);
        holders.Columns.Add("PID", 74);
        holders.Columns.Add("详情", 465);
        holders.Resize += (_, _) => holders.Columns[2].Width =
            Math.Max(240, holders.ClientSize.Width - holders.Columns[0].Width - holders.Columns[1].Width - 8);
        holders.SelectedIndexChanged += (_, _) => UpdateActions();
        layout.Controls.Add(holders, 0, 2);
        layout.Controls.Add(details, 0, 4);
        layout.Controls.Add(Ui.Pair(Ui.Actions(closeApp, terminate), dismiss), 0, 6);
        closeApp.Click += async (_, _) => await ExecuteAsync(false);
        terminate.Click += async (_, _) => await ExecuteAsync(true);
        refresh.Click += async (_, _) => await ScanAsync();
        dismiss.Click += (_, _) => Close();
        CancelButton = dismiss;
        Shown += async (_, _) => await ScanAsync();
        FormClosing += (_, e) =>
        {
            if (active == null) return;
            e.Cancel = true;
            closing = true;
            active.Cancel();
            status.Text = "正在取消并返回…";
            dismiss.Enabled = false;
        };
        UpdateActions();
    }

    private LockHolder[] Selected() => holders.SelectedItems.Cast<ListViewItem>().Select(item => (LockHolder)item.Tag!).ToArray();

    private void UpdateActions()
    {
        var selected = Selected();
        bool canAct = active == null && selected.Length > 0;
        refresh.Enabled = active == null;
        closeApp.Enabled = canAct && selected.All(holder => holder.CanClose);
        terminate.Enabled = canAct && selected.All(holder => holder.CanTerminate);
    }

    private async Task ScanAsync()
    {
        if (active != null) return;
        active = new CancellationTokenSource();
        UpdateActions();
        try { await ReadHoldersAsync(active.Token); }
        catch (OperationCanceledException) { status.Text = "扫描已取消"; }
        catch (Exception ex) { ShowError(ex); }
        finally { FinishOperation(); }
    }

    private async Task ReadHoldersAsync(CancellationToken token)
    {
        status.Text = $"正在检查 {paths.Length} 个目标及文件夹中的项目…";
        holders.Items.Clear();
        var scan = await Task.Run(() => Locks.Scan(paths, token), token);
        token.ThrowIfCancellationRequested();
        holders.BeginUpdate();
        try
        {
            foreach (var holder in scan.Holders)
                holders.Items.Add(new ListViewItem(new[] { holder.Name, holder.Pid.ToString(), holder.Detail })
                    { Tag = holder, ToolTipText = holder.Detail });
        }
        finally { holders.EndUpdate(); }
        status.Text = scan.Holders.Count == 0
            ? (scan.Warnings.Count == 0 ? "本次扫描未发现占用程序。" : "已检查的项目未发现占用程序，部分项目未能完整检查。")
            : $"发现 {scan.Holders.Count} 个占用程序，选中后可操作。";
        log(status.Text);
        foreach (var warning in scan.Warnings.Take(40)) AddDetail(warning);
        if (scan.Warnings.Count > 40) AddDetail($"另有 {scan.Warnings.Count - 40} 条扫描提示。");
    }

    private async Task ExecuteAsync(bool force)
    {
        var selected = Selected();
        if (active != null || selected.Length == 0) return;
        string verb = force ? "结束进程" : "请求正常关闭";
        using var confirmation = new ConfirmWindow(verb,
            force ? "结束选中的进程？" : "请求选中的程序退出？",
            force ? "进程将被强制终止，未保存的更改可能丢失。" : "程序可能弹出保存提示。请在程序退出后重新扫描。",
            selected.Select(holder => $"{holder.Name}  ·  PID {holder.Pid}").ToArray(), verb);
        if (confirmation.ShowDialog(this) != DialogResult.OK) return;
        active = new CancellationTokenSource();
        UpdateActions();
        try
        {
            foreach (var holder in selected)
            {
                active.Token.ThrowIfCancellationRequested();
                status.Text = $"{verb} · {holder.Name} ({holder.Pid})";
                var token = active.Token;
                string result = await Task.Run(() => force ? Locks.Terminate(holder, token) : Locks.RequestClose(holder, token), token);
                AddDetail(result);
            }
            await Task.Delay(400, active.Token);
            await ReadHoldersAsync(active.Token);
        }
        catch (OperationCanceledException) { status.Text = "操作已取消"; }
        catch (Exception ex) { ShowError(ex); }
        finally { FinishOperation(); }
    }

    private void AddDetail(string text)
    {
        log(text);
        if (details.TextLength > 24_000) details.Clear();
        details.AppendText((details.TextLength == 0 ? "" : Environment.NewLine) + text);
    }

    private void ShowError(Exception ex)
    {
        status.Text = "检查未能完成，详情见下方。";
        AddDetail(ex.Message);
    }

    private void FinishOperation()
    {
        active!.Dispose();
        active = null;
        UpdateActions();
        if (closing) Close();
    }
}
