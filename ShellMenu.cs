using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace IMOwner;

internal static class ShellMenu
{
    private static readonly (string Name, string Label, string Argument)[] Verbs =
    [
        ("IMOwner.Take", "使用 IMOwner 获取所有权", "--take"),
        ("IMOwner.Unlock", "使用 IMOwner 检查并解除占用", "--unlock")
    ];

    private static IEnumerable<(string Key, string Label, string Command)> Entries()
    {
        foreach (string type in new[] { "*", "Directory" })
        foreach (var verb in Verbs)
            yield return ($@"Software\Classes\{type}\shell\{verb.Name}", verb.Label,
                $"\"{Application.ExecutablePath}\" {verb.Argument} \"%1\"");
    }

    public static bool IsInstalled()
    {
        foreach (var entry in Entries())
        {
            using var command = Registry.CurrentUser.OpenSubKey(entry.Key + @"\command");
            if (!string.Equals(command?.GetValue(null) as string, entry.Command, StringComparison.OrdinalIgnoreCase))
                return false;
        }
        return true;
    }

    public static bool HasEntries()
    {
        foreach (var entry in Entries())
        {
            using var verb = Registry.CurrentUser.OpenSubKey(entry.Key);
            if (verb is not null) return true;
        }
        return false;
    }

    public static void Install()
    {
        try
        {
            foreach (var entry in Entries())
            {
                using var verb = Registry.CurrentUser.CreateSubKey(entry.Key);
                verb.SetValue(null, entry.Label);
                verb.SetValue("Icon", $"\"{Application.ExecutablePath}\",0");
                verb.SetValue("MultiSelectModel", "Single");
                using var command = verb.CreateSubKey("command");
                command.SetValue(null, entry.Command);
            }
        }
        finally { NotifyExplorer(); }
    }

    public static void Remove()
    {
        try
        {
            foreach (var entry in Entries())
                Registry.CurrentUser.DeleteSubKeyTree(entry.Key, throwOnMissingSubKey: false);
        }
        finally { NotifyExplorer(); }
    }

    private static void NotifyExplorer() => SHChangeNotify(0x08000000 /* SHCNE_ASSOCCHANGED */, 0, 0, 0);

    [DllImport("shell32.dll")]
    private static extern void SHChangeNotify(int eventId, uint flags, nint item1, nint item2);
}
