using System.Net.Sockets;
using OrcaleClient;

var host = "login.us.wizard101.com";
var port = 12000;
var captureCount = 1;
string? captureDir = null;
string? verifyDir = null;
string? buildAcceptFromOffer = null;
string? keyringPath = null; // null → resolve via Keyring.ResolvePath
bool runProbe = false;
string? probeDryRunOffer = null;
string probeLogDir = "probe-logs";

for (int i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--host" when i + 1 < args.Length: host = args[++i]; break;
        case "--port" when i + 1 < args.Length: port = int.Parse(args[++i]); break;
        case "--capture" when i + 1 < args.Length:
            captureCount = int.Parse(args[++i]);
            captureDir = "../captures";
            break;
        case "--dir" when i + 1 < args.Length: captureDir = args[++i]; break;
        case "--verify-only" when i + 1 < args.Length: verifyDir = args[++i]; break;
        case "--build-accept" when i + 1 < args.Length: buildAcceptFromOffer = args[++i]; break;
        case "--test-aes": Environment.ExitCode = SelfTest.RunAesRoundTrip(); return;
        case "--probe-handshake": runProbe = true; break;
        case "--probe-dry-run" when i + 1 < args.Length: probeDryRunOffer = args[++i]; break;
        case "--log-dir" when i + 1 < args.Length: probeLogDir = args[++i]; break;
        case "--keyring" when i + 1 < args.Length: keyringPath = args[++i]; break;
        default:
            if (i == 0 && !args[i].StartsWith("--")) host = args[i];
            else if (i == 1 && !args[i].StartsWith("--")) port = int.Parse(args[i]);
            break;
    }
}

var keyring = Keyring.LoadFromJson(keyringPath);
var verifier = new OfferVerifier(keyring);
Console.WriteLine($"Loaded keyring with {keyring.Operands.Count} entries: [{string.Join(", ", keyring.Operands)}]");

if (verifyDir is not null)
{
    var files = Directory.GetFiles(verifyDir, "session_offer_*.bin");
    Array.Sort(files);
    Console.WriteLine($"\nVerifying {files.Length} captures from {verifyDir}\n");
    int passed = 0;
    foreach (var f in files)
    {
        var bytes = await File.ReadAllBytesAsync(f);
        var r = verifier.Verify(bytes);
        var name = Path.GetFileName(f);
        if (r.Valid)
        {
            Console.WriteLine($"  PASS  operand={r.Operand,3}  scheme={r.MatchedScheme}  {name}");
            passed++;
        }
        else
        {
            Console.WriteLine($"  FAIL  operand={r.Operand,3}  reason={r.MatchedScheme}  {name}");
        }
    }
    Console.WriteLine($"\n{passed}/{files.Length} verified");
    return;
}

if (probeDryRunOffer is not null)
{
    using var dryLog = new ProbeLogger(probeLogDir);
    new LoginProbe(keyring, dryLog).DryRun(await File.ReadAllBytesAsync(probeDryRunOffer));
    return;
}

if (runProbe)
{
    using var probeLog = new ProbeLogger(probeLogDir);
    probeLog.Info($"OrcaleClient probe target: {host}:{port}");
    probeLog.Info("about to open TCP connection — last chance to abort (Ctrl+C)");
    await Task.Delay(TimeSpan.FromSeconds(2));
    var probe = new LoginProbe(keyring, probeLog);
    try
    {
        await probe.RunAsync(host, port, TimeSpan.FromSeconds(10));
    }
    catch (Exception ex)
    {
        probeLog.Info($"FATAL: {ex.GetType().Name}: {ex.Message}");
    }
    Console.WriteLine($"\nProbe log saved to: {probeLog.LogPath}");
    Console.WriteLine("Send this log file back for analysis.");
    return;
}

if (buildAcceptFromOffer is not null)
{
    var offerBytes = await File.ReadAllBytesAsync(buildAcceptFromOffer);
    Console.WriteLine($"\nLoaded OFFER from {buildAcceptFromOffer} ({offerBytes.Length} B)");

    var v = verifier.Verify(offerBytes);
    Console.WriteLine($"  verify: valid={v.Valid} operand={v.Operand} scheme={v.MatchedScheme}");
    if (!v.Valid) { Console.WriteLine("ABORT: OFFER signature did not verify"); return; }

    var parsed = OfferParser.Parse(offerBytes);
    Console.WriteLine($"  parsed: session_id=0x{parsed.SessionId:X4} operand={parsed.Operand} iv_hex={Convert.ToHexString(parsed.ProbableAesIv)}");

    var builder = new SessionAcceptBuilder(keyring);
    var built = builder.Build(parsed);

    Console.WriteLine($"\nBuilt SESSION_ACCEPT body ({built.Body.Length} B):");
    Console.WriteLine($"  AES-128 key (NEVER reuse this in a real session): {Convert.ToHexString(built.AesKey)}");
    Console.WriteLine($"  body hex:");
    for (int o = 0; o < built.Body.Length; o += 32)
    {
        var len = Math.Min(32, built.Body.Length - o);
        Console.WriteLine($"    0x{o:X3}: {Convert.ToHexString(built.Body, o, len)}");
    }

    var frame = SessionAcceptBuilder.ToFrame(built.Body);
    Console.WriteLine($"\nWire-ready 0xF00D frame ({frame.Length} B):");
    for (int o = 0; o < Math.Min(64, frame.Length); o += 32)
    {
        var len = Math.Min(32, frame.Length - o);
        Console.WriteLine($"    0x{o:X3}: {Convert.ToHexString(frame, o, len)}");
    }
    Console.WriteLine($"    ... ({frame.Length - 64} bytes elided)");
    Console.WriteLine("\nNot sent. To validate further, hex-dump matches moonlight fixture or send to login server (separate command).");
    return;
}

if (captureDir is not null) Directory.CreateDirectory(captureDir);

for (int run = 1; run <= captureCount; run++)
{
    Console.WriteLine($"[{run}/{captureCount}] Connecting to {host}:{port}…");
    using var tcp = new TcpClient();
    await tcp.ConnectAsync(host, port);

    var reader = new FrameReader(tcp.GetStream());
    var frame = await reader.ReadAsync();
    if (frame is null)
    {
        Console.WriteLine("  Server closed before sending a frame.");
        continue;
    }

    Console.WriteLine($"  {frame.Describe()}");
    var v = verifier.Verify(frame.Payload);
    Console.WriteLine($"  verify: valid={v.Valid} operand={v.Operand} scheme={v.MatchedScheme}");

    if (captureDir is not null)
    {
        var stamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var path = Path.Combine(captureDir, $"session_offer_{run:D2}_{stamp}.bin");
        await File.WriteAllBytesAsync(path, frame.Payload);
        Console.WriteLine($"  saved → {path}");
    }

    if (run < captureCount) await Task.Delay(400);
}
