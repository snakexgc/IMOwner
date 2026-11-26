namespace IMOwner;

internal sealed class WrappingCheckBox : CheckBox
{
    public override Size GetPreferredSize(Size proposedSize)
    {
        var natural = base.GetPreferredSize(Size.Empty);
        if (proposedSize.Width <= 1 || proposedSize.Width >= natural.Width) return natural;

        // The native checkbox wraps its caption when painting, but reports one line during layout.
        const TextFormatFlags flags = TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix;
        var single = TextRenderer.MeasureText(Text, Font, Size.Empty, flags | TextFormatFlags.SingleLine);
        int captionWidth = Math.Max(1, proposedSize.Width - (natural.Width - single.Width));
        var wrapped = TextRenderer.MeasureText(Text, Font, new Size(captionWidth, int.MaxValue),
            flags | TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl);
        return new Size(proposedSize.Width, natural.Height + Math.Max(0, wrapped.Height - single.Height));
    }
}

internal static class Ui
{
    internal static readonly Color Ink = SystemInformation.HighContrast ? SystemColors.WindowText : Color.FromArgb(27, 43, 56);
    internal static readonly Color Muted = SystemInformation.HighContrast ? SystemColors.WindowText : Color.FromArgb(76, 94, 106);
    internal static readonly Color Canvas = SystemInformation.HighContrast ? SystemColors.Control : Color.FromArgb(240, 244, 246);
    internal static readonly Color Surface = SystemColors.Window;
    internal static readonly Color Accent = SystemInformation.HighContrast ? SystemColors.Highlight : Color.FromArgb(18, 91, 104);
    private static readonly Font Body = new("Microsoft YaHei UI", 9.5f);
    private static readonly Font Section = new("Microsoft YaHei UI", 12, FontStyle.Bold);
    private static readonly Font Title = new("Microsoft YaHei UI", 18, FontStyle.Bold);

    internal static void Window(Form form, string title, Size size, Size minimum)
    {
        form.Text = title;
        form.AutoScaleDimensions = new SizeF(96, 96);
        form.AutoScaleMode = AutoScaleMode.Dpi;
        form.Font = Body;
        form.BackColor = Canvas;
        form.ForeColor = Ink;
        form.StartPosition = FormStartPosition.CenterScreen;
        form.ClientSize = size;
        form.MinimumSize = minimum;
        form.Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
    }

    internal static Label Label(string text, bool heading = false, bool title = false) => new()
    {
        Text = text, Dock = DockStyle.Fill, Margin = Padding.Empty,
        TextAlign = ContentAlignment.MiddleLeft, UseMnemonic = false,
        ForeColor = heading || title ? Ink : Muted, Font = title ? Title : heading ? Section : Body
    };

    internal static Button Button(string text, bool primary = false)
    {
        var button = new Button
        {
            Text = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlatStyle = FlatStyle.Flat, BackColor = primary ? Accent : Surface,
            ForeColor = primary ? SystemColors.HighlightText : Ink, UseVisualStyleBackColor = false,
            Padding = new Padding(8, 3, 8, 3), Margin = new Padding(0, 0, 6, 0),
            Cursor = Cursors.Hand
        };
        button.FlatAppearance.BorderColor = primary ? Accent : SystemColors.ControlDark;
        button.EnabledChanged += (_, _) =>
        {
            button.BackColor = button.Enabled ? (primary ? Accent : Surface) : SystemColors.Control;
            button.FlatAppearance.BorderColor = primary && button.Enabled ? Accent : SystemColors.ControlDark;
        };
        return button;
    }

    internal static TableLayoutPanel Rows(params float[] sizes)
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, Margin = Padding.Empty,
            ColumnCount = 1, RowCount = sizes.Length
        };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (var size in sizes)
            panel.RowStyles.Add(size < 0 ? new RowStyle(SizeType.Percent, -size) :
                size == 0 ? new RowStyle(SizeType.AutoSize) : new RowStyle(SizeType.Absolute, size));
        return panel;
    }

    internal static FlowLayoutPanel Actions(params Control[] controls)
    {
        var panel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight, WrapContents = false,
            Margin = Padding.Empty, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink
        };
        panel.Controls.AddRange(controls);
        return panel;
    }

    internal static TableLayoutPanel Pair(Control left, Control right)
    {
        var row = new TableLayoutPanel { ColumnCount = 2, RowCount = 1, Dock = DockStyle.Fill, Margin = Padding.Empty };
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        right.Anchor = AnchorStyles.Right;
        right.Margin = Padding.Empty;
        row.Controls.Add(left, 0, 0);
        row.Controls.Add(right, 1, 0);
        return row;
    }
}
