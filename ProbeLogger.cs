namespace OrcaleClient;

/// <summary>
/// Mirrors timestamped log lines to console + a .log file in <paramref name="logDir"/>.
/// Used by the live probe so we capture everything the server sends back, including
/// raw bytes, decryption attempts, and timing.
/// </summary>
public sealed class ProbeLogger : IDisposable
{
    private readonly StreamWriter _file;
    public string LogPath { get; }

    public ProbeLogger(string logDir)
    {
        Directory.CreateDirectory(logDir);
        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd_HHmmss");
        LogPath = Path.Combine(logDir, $"probe_{stamp}.log");
        _file = new StreamWriter(LogPath) { AutoFlush = true };
        Info($"=== probe started {DateTimeOffset.UtcNow:O} ===");
        Info($"log file: {Path.GetFullPath(LogPath)}");
    }

    public void Info(string msg)
    {
        var t = DateTimeOffset.UtcNow.ToString("HH:mm:ss.fff");
        var line = $"[{t}] {msg}";
        Console.WriteLine(line);
        _file.WriteLine(line);
    }

    public void Hex(string label, ReadOnlySpan<byte> bytes)
    {
        Info($"{label} ({bytes.Length}B):");
        for (int o = 0; o < bytes.Length; o += 32)
        {
            var len = Math.Min(32, bytes.Length - o);
            var line = $"  0x{o:X4}: {Convert.ToHexString(bytes.Slice(o, len))}";
            Console.WriteLine(line);
            _file.WriteLine(line);
        }
    }

    public void Dispose()
    {
        Info($"=== probe ended {DateTimeOffset.UtcNow:O} ===");
        _file.Dispose();
    }
}
