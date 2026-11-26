namespace IMOwner;

internal static class FilePaths
{
    internal static string FullPath(string value)
    {
        // Explorer and directory enumeration can supply literal NTFS names without
        // an extended prefix. Normal Win32 normalization would select a sibling.
        if (!value.StartsWith(@"\\?\", StringComparison.Ordinal) && Path.IsPathFullyQualified(value))
        {
            var parts = value.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Any(part => part is not ("." or "..") && (part.EndsWith('.') || part.EndsWith(' '))))
            {
                if (parts.Any(part => part is "." or ".."))
                    throw new ArgumentException("特殊文件名与相对目录标记不能混用，请选择完整路径。");
                var literal = value.Replace('/', '\\');
                value = literal.StartsWith(@"\\", StringComparison.Ordinal)
                    ? @"\\?\UNC\" + literal[2..] : @"\\?\" + literal;
            }
        }
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(value));
    }
}
