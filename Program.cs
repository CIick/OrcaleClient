using System.Net.Sockets;
using OrcaleClient;

var host = "login.us.wizard101.com";
var port = 12000;
var captureCount = 1;
string? captureDir = null;
string? verifyDir = null;
string? buildAcceptFromOffer = null;
string? keyringPath = null;
string? clientSigPath = null;
bool runProbe = false;
string? probeDryRunOffer = null;
string probeLogDir = "probe-logs";
var readTimeoutSec = 30;
uint challengeAnswerOverride = 0;
bool forceChallengeOverride = false;
byte? oaepFlagsOverride = null;
uint? postAnswerConst = null;
uint? keepAliveCounterOverride = null;
int keepAliveInnerLen = 10;
string? loginUsername = null;
string? loginPassword = null;
bool silent = false;
string? loginFilePath = null;

if (args.Length >= 1 && args[0] == "--test-clientsig")
{
    var vectors = args.Length >= 2 ? args[1] : @"..\wizproxy-keys\test_vectors.json";
    Environment.Exit(ClientSigSelfTest.Run(vectors));
}
if (args.Length >= 1 && args[0] == "--test-streaming-gcm")
{
    Environment.Exit(StreamingAesGcmSelfTest.Run());
}

if (args.Length >= 1 && args[0] == "--test-rec1")
{
    Environment.Exit(RecordEncryptionSelfTest.Run());
}

if (args.Length >= 1 && args[0] == "--compute-rec1")
{
    // --compute-rec1 USERNAME PASSWORD SID_HEX TS_HEX OPERAND_DEC MILLISECONDS_DEC
    if (args.Length < 7)
    {
        Console.Error.WriteLine("Usage: --compute-rec1 USERNAME PASSWORD SID_HEX TS_HEX OPERAND_DEC MILLISECONDS_DEC");
        Environment.Exit(2);
    }
    var u = args[1];
    var p = args[2];
    uint sid     = uint.Parse(args[3].StartsWith("0x") ? args[3][2..] : args[3], System.Globalization.NumberStyles.HexNumber);
    uint ts      = uint.Parse(args[4].StartsWith("0x") ? args[4][2..] : args[4], System.Globalization.NumberStyles.HexNumber);
    uint operand = uint.Parse(args[5]);
    uint ms      = uint.Parse(args[6]);

    var hashedPw     = RecordEncryption.HashPassword(p);
    var intermediate = RecordEncryption.SecondaryEncrypt(hashedPw, sid, ts, ms);     // metadata uses MS
    var key1         = RecordEncryption.DeriveKey1(sid, ts, operand);                // key uses OP
    var rec1         = RecordEncryption.BuildRec1(u, p, sid, ts, operand, ms);

    Console.WriteLine($"sid=0x{sid:X4}  ts=0x{ts:X8}  operand={operand}  ms={ms}");
    Console.WriteLine($"username='{u}'  password=<{p.Length} chars>");
    Console.WriteLine($"hashedPw     base64 ({hashedPw.Length} chars): {hashedPw}");
    Console.WriteLine($"intermediate base64 ({intermediate.Length} chars): {intermediate}");
    Console.WriteLine($"Key1         ({key1.Length}B)         : {Convert.ToHexString(key1)}");
    Console.WriteLine($"Rec1         ({rec1.Length}B)         : {Convert.ToHexString(rec1)}");
    Environment.Exit(0);
}

if (args.Length >= 1 && args[0] == "--decrypt-rec1")
{
    Environment.Exit(DecryptRec1Test.Run(args));
}

if (args.Length >= 1 && args[0] == "--gcm-diff")
{
    Environment.Exit(GcmDiffTest.Run(args));
}

if (args.Length >= 1 && args[0] == "--verify-rec1")
{
    // --verify-rec1 USERNAME INTERMEDIATE_B64 SID_HEX TS_HEX OPERAND_HEX  EXPECTED_REC1_HEX
    if (args.Length < 7)
    {
        Console.Error.WriteLine("Usage: --verify-rec1 USERNAME INTERMEDIATE_B64 SID_HEX TS_HEX OPERAND_HEX EXPECTED_REC1_HEX");
        Environment.Exit(2);
    }
    var u = args[1];
    var inter = args[2];
    uint sid     = uint.Parse(args[3].StartsWith("0x") ? args[3][2..] : args[3], System.Globalization.NumberStyles.HexNumber);
    uint ts      = uint.Parse(args[4].StartsWith("0x") ? args[4][2..] : args[4], System.Globalization.NumberStyles.HexNumber);
    uint operand = uint.Parse(args[5].StartsWith("0x") ? args[5][2..] : args[5], System.Globalization.NumberStyles.HexNumber);
    var expected = Convert.FromHexString(args[6]);

    var got = RecordEncryption.BuildRec1WithIntermediate(u, inter, sid, ts, operand);
    Console.WriteLine($"computed ({got.Length}B): {Convert.ToHexString(got)}");
    Console.WriteLine($"expected ({expected.Length}B): {Convert.ToHexString(expected)}");
    Console.WriteLine($"MATCH: {got.SequenceEqual(expected)}");
    Environment.Exit(got.SequenceEqual(expected) ? 0 : 1);
}

if (args.Length >= 4 && args[0] == "--compute-challenge")
{
    // --compute-challenge MASK_HEX SPEC_HEX KEY_HEX [client-sig-path]
    var sigPath = args.Length >= 5 ? args[4] : null;
    var sig = ClientSig.LoadFromFile(sigPath);
    uint mask = uint.Parse(args[1].StartsWith("0x") ? args[1][2..] : args[1], System.Globalization.NumberStyles.HexNumber);
    uint sp   = uint.Parse(args[2].StartsWith("0x") ? args[2][2..] : args[2], System.Globalization.NumberStyles.HexNumber);
    uint kk   = uint.Parse(args[3].StartsWith("0x") ? args[3][2..] : args[3], System.Globalization.NumberStyles.HexNumber);
    var msg = new byte[12];
    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(0), mask);
    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(4), sp);
    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(8), kk);
    var ans = ClientSigChallenge.ComputeVerbose(sig, msg);
    var ans2 = ClientSigChallenge.Compute(sig, msg);
    Console.WriteLine($"ComputeVerbose answer: 0x{ans:X8}");
    Console.WriteLine($"Compute answer:        0x{ans2:X8}");
    Console.WriteLine($"match: {ans == ans2}");
    return;
}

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
        case "--probe-handshake": runProbe = true; break;
        case "--probe-dry-run" when i + 1 < args.Length: probeDryRunOffer = args[++i]; break;
        case "--log-dir" when i + 1 < args.Length: probeLogDir = args[++i]; break;
        case "--read-timeout" when i + 1 < args.Length: readTimeoutSec = int.Parse(args[++i]); break;
        case "--challenge-answer" when i + 1 < args.Length:
            challengeAnswerOverride = uint.Parse(args[++i].StartsWith("0x") ? args[i][2..] : args[i],
                args[i - 1].EndsWith("answer") && args[i].StartsWith("0x")
                    ? System.Globalization.NumberStyles.HexNumber
                    : System.Globalization.NumberStyles.Integer);
            forceChallengeOverride = true;
            break;
        case "--keyring" when i + 1 < args.Length: keyringPath = args[++i]; break;
        case "--client-sig" when i + 1 < args.Length: clientSigPath = args[++i]; break;
        case "--no-client-sig":
            // sentinel: skip auto-loading ClientSig.dec.bin entirely (used to test wire failure modes)
            clientSigPath = "<DISABLED>";
            break;
        case "--oaep-flags" when i + 1 < args.Length:
            oaepFlagsOverride = byte.Parse(args[++i].StartsWith("0x") ? args[i][2..] : args[i],
                System.Globalization.NumberStyles.HexNumber);
            break;
        case "--post-answer-const" when i + 1 < args.Length:
            postAnswerConst = uint.Parse(args[++i].StartsWith("0x") ? args[i][2..] : args[i],
                System.Globalization.NumberStyles.HexNumber);
            break;
        case "--keepalive-counter" when i + 1 < args.Length:
            keepAliveCounterOverride = uint.Parse(args[++i].StartsWith("0x") ? args[i][2..] : args[i],
                System.Globalization.NumberStyles.HexNumber);
            break;
        case "--keepalive-len" when i + 1 < args.Length:
            keepAliveInnerLen = int.Parse(args[++i]);
            break;
        case "--username" when i + 1 < args.Length: loginUsername = args[++i]; break;
        case "--password" when i + 1 < args.Length: loginPassword = args[++i]; break;
        case "--silent": case "--quiet": silent = true; break;
        case "--login-file" when i + 1 < args.Length: loginFilePath = args[++i]; break;
        default:
            if (i == 0 && !args[i].StartsWith("--")) host = args[i];
            else if (i == 1 && !args[i].StartsWith("--")) port = int.Parse(args[i]);
            break;
    }
}

// If username/password not given on CLI, try to load from login.txt
// (next to the exe, current dir, or --login-file path). Format: line 1 = username, line 2 = password.
// Lines starting with '#' or blank lines are ignored.
if (loginUsername is null && loginPassword is null)
{
    var candidates = new[]
    {
        loginFilePath,
        Path.Combine(AppContext.BaseDirectory, "login.txt"),
        Path.Combine(Environment.CurrentDirectory, "login.txt"),
    };
    foreach (var c in candidates)
    {
        if (c is not null && File.Exists(c))
        {
            var lines = File.ReadAllLines(c)
                .Select(l => l.Trim())
                .Where(l => l.Length > 0 && !l.StartsWith('#'))
                .ToArray();
            if (lines.Length >= 2)
            {
                loginUsername = lines[0];
                loginPassword = lines[1];
                if (!silent) Console.WriteLine($"Loaded credentials from {c}");
            }
            break;
        }
    }
}

void Banner(string s) { if (!silent) Console.WriteLine(s); }

var keyring = Keyring.LoadFromJson(keyringPath);
var verifier = new OfferVerifier(keyring);
Banner($"Loaded keyring with {keyring.Operands.Count} entries: [{string.Join(", ", keyring.Operands)}]  raw_buf={keyring.RawBuf.Length}B  source=STATIC (verified correct via CE BP)");

ClientSig? clientSig = null;
if (clientSigPath == "<DISABLED>")
{
    Banner("ClientSig: disabled via --no-client-sig (challenge_answer will use override).");
}
else
{
    try
    {
        clientSig = ClientSig.LoadFromFile(clientSigPath);
        Banner($"Loaded ClientSig: offsets={clientSig.Offsets.Length}B modules={clientSig.Modules.Length}B code={clientSig.Code.Length}B");
    }
    catch (FileNotFoundException ex)
    {
        Banner($"ClientSig NOT loaded: {ex.Message}");
        Banner("  challenge_answer will fall back to override (default 0).");
    }
}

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

var probeOptions = new ProbeOptions
{
    Sig = clientSig,
    ChallengeAnswerOverride = challengeAnswerOverride,
    ForceChallengeOverride = forceChallengeOverride,
    OaepFlags = oaepFlagsOverride,
    PostAnswerConst = postAnswerConst,
    ReadTimeout = TimeSpan.FromSeconds(readTimeoutSec),
    SendKeepAlive = !args.Contains("--no-keepalive"),
    KeepAliveCounter = keepAliveCounterOverride,
    KeepAliveInnerLen = keepAliveInnerLen,
    Username = loginUsername,
    Password = loginPassword,
};

if (probeDryRunOffer is not null)
{
    using var dryLog = new ProbeLogger(probeLogDir);
    new LoginProbe(keyring, dryLog).DryRun(await File.ReadAllBytesAsync(probeDryRunOffer), probeOptions);
    return;
}

if (runProbe)
{
    using var probeLog = new ProbeLogger(probeLogDir, silent);
    probeLog.Info($"OrcaleClient probe target: {host}:{port}");
    if (!silent)
    {
        probeLog.Info("about to open TCP connection — last chance to abort (Ctrl+C)");
        await Task.Delay(TimeSpan.FromSeconds(2));
    }
    var probe = new LoginProbe(keyring, probeLog);
    try
    {
        await probe.RunAsync(host, port, probeOptions);
    }
    catch (Exception ex)
    {
        probeLog.Info($"FATAL: {ex.GetType().Name}: {ex.Message}");
        probe.GetType();   // keep compiler happy that probe is used
    }

    // Final summary (always shown, even in silent mode).
    if (silent)
    {
        switch (probe.LastOutcome)
        {
            case LoginOutcome.AuthAccepted:
                Console.WriteLine($"OK   login accepted  user={loginUsername}  user_id={probe.LastUserId}");
                Environment.ExitCode = 0;
                break;
            case LoginOutcome.AuthRejected:
                Console.WriteLine($"FAIL login rejected  user={loginUsername}  error={probe.LastAuthError}");
                Environment.ExitCode = 2;
                break;
            default:
                Console.WriteLine($"FAIL no AUTHEN_RSP received (server silent or connection error)  log={probeLog.LogPath}");
                Environment.ExitCode = 3;
                break;
        }
    }
    else
    {
        Console.WriteLine($"\nProbe log saved to: {probeLog.LogPath}");
        Console.WriteLine("Send this log file back for analysis.");
    }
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
    Console.WriteLine($"  parsed: session_id=0x{parsed.SessionId:X4} operand={parsed.Operand} fnv=({parsed.FnvOff},{parsed.FnvLen}) echo=0x{parsed.Echo:X8} ts=0x{parsed.UnixTimestamp:X8}");

    var builder = new SessionAcceptBuilder(keyring)
    {
        Sig = clientSig,
        ChallengeAnswerOverride = challengeAnswerOverride,
        ForceOverride = forceChallengeOverride,
    };
    var built = builder.Build(parsed);

    Console.WriteLine($"\nchallenge_answer: 0x{built.ChallengeAnswer:X8}  (source: {(clientSig != null && !forceChallengeOverride ? "ClientSig.Compute" : "override")})");
    Console.WriteLine($"OAEP plaintext (49B): {Convert.ToHexString(built.OaepPlaintext)}");
    Console.WriteLine($"  AES-128 key (NEVER reuse this in a real session): {Convert.ToHexString(built.AesKey)}");
    Console.WriteLine($"  AES initial nonce: {Convert.ToHexString(built.AesNonce)}");
    Console.WriteLine($"\nACCEPT body ({built.Body.Length}B):");
    for (int o = 0; o < built.Body.Length; o += 32)
    {
        var len = Math.Min(32, built.Body.Length - o);
        Console.WriteLine($"    0x{o:X3}: {Convert.ToHexString(built.Body, o, len)}");
    }

    var frame = SessionAcceptBuilder.ToFrame(built.Body);
    Console.WriteLine($"\nWire-ready 0xF00D frame ({frame.Length} B): first 64 bytes:");
    Console.WriteLine($"    {Convert.ToHexString(frame, 0, Math.Min(64, frame.Length))}");
    Console.WriteLine("\nNot sent.");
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
