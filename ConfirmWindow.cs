namespace IMOwner;

internal sealed class ConfirmWindow : Form
{
    internal ConfirmWindow(string title, string heading, string explanation, IReadOnlyList<string> items, string verb)
    {
        Ui.Window(this, title, new Size(620, 340), new Size(500, 315));
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = false;
        MaximizeBox = false;
        var layout = Ui.Rows(52, 48, -100, 12, 39);
        layout.Padding = new Padding(18, 4, 18, 12);
        Controls.Add(layout);
        layout.Controls.Add(Ui.Label(heading, heading: true), 0, 0);
        layout.Controls.Add(Ui.Label(explanation), 0, 1);
        var list = new ListBox { Dock = DockStyle.Fill, HorizontalScrollbar = true, IntegralHeight = false, AccessibleName = "操作目标" };
        list.Items.AddRange(items.Cast<object>().ToArray());
        layout.Controls.Add(list, 0, 2);
        var back = Ui.Button("取消");
        back.DialogResult = DialogResult.Cancel;
        var confirm = Ui.Button(verb, primary: true);
        confirm.DialogResult = DialogResult.OK;
        var buttons = Ui.Actions(back, confirm);
        buttons.FlowDirection = FlowDirection.RightToLeft;
        layout.Controls.Add(buttons, 0, 4);
        CancelButton = back;
        ActiveControl = back;
    }
}
