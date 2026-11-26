namespace IMOwner;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        if (args.FirstOrDefault() == "--owner-worker")
            return OwnerRunner.Worker(args);

        if (!TryParseLaunch(args, out var action, out var paths))
        {
            MessageBox.Show("请从资源管理器打开，或传入文件或文件夹的完整路径。", "IMOwner",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 1;
        }
        try { return SingleInstance.Run(args, action, paths); }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "IMOwner · 无法打开窗口", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return 1;
        }
    }

    internal static bool TryParseLaunch(string[]? args, out StartupAction action, out string[] paths)
    {
        paths = [];
        action = args?.FirstOrDefault() switch
        {
            "--take" => StartupAction.Take,
            "--unlock" => StartupAction.Unlock,
            _ => StartupAction.None
        };
        if (args is null || args.Length > 16384 ||
            args.Any(arg => string.IsNullOrEmpty(arg)) || args.Sum(arg => (long)arg.Length) > 32767)
            return false;
        var input = action == StartupAction.None ? args : args[1..];
        if ((action != StartupAction.None && input.Length == 0) ||
            input.Any(path => !Path.IsPathFullyQualified(path) || path.Any(char.IsControl)))
            return false;
        try
        {
            paths = input.Select(FilePaths.FullPath).ToArray();
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException)
        {
            return false;
        }
    }
}

internal enum StartupAction { None, Take, Unlock }
