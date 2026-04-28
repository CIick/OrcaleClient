using System.Buffers.Binary;
using System.Net.Sockets;

namespace OrcaleClient;

public sealed class ProbeOptions
{
    /// <summary>If set, the answer is computed from this sig + the OFFER's challenge_buf.</summary>
    public ClientSig? Sig { get; init; }

    /// <summary>Manual override (used when Sig is null, or with ForceChallengeOverride=true).</summary>
    public uint ChallengeAnswerOverride { get; init; } = 0;

    /// <summary>Force the override even when Sig is set (for negative tests).</summary>
    public bool ForceChallengeOverride { get; init; } = false;

    public TimeSpan ReadTimeout { get; init; } = TimeSpan.FromSeconds(30);
}

/// <summary>
/// Probe one SESSION_OFFER → SESSION_ACCEPT exchange against a real KI server, with
/// the post-wizproxy spec for the OAEP plaintext (49 bytes, FNV key_hash, etc).
///
/// We do NOT send a KEEP_ALIVE in this iteration — post-handshake AES-GCM is a
/// streaming design that we haven't reimplemented yet. The probe sends ACCEPT
/// and reads whatever the server sends back (encrypted bytes if it accepts;
/// FIN if it rejects).
/// </summary>
public sealed class LoginProbe
{
    private readonly Keyring _keyring;
    private readonly OfferVerifier _verifier;
    private readonly ProbeLogger _log;

    public LoginProbe(Keyring keyring, ProbeLogger log)
    {
        _keyring = keyring;
        _verifier = new OfferVerifier(keyring);
        _log = log;
    }

    public async Task RunAsync(string host, int port, ProbeOptions options)
    {
        _log.Info($"--- LoginProbe.RunAsync ---");
        var sigDesc = options.Sig is null ? "<none>" : $"loaded (off={options.Sig.Offsets.Length} mod={options.Sig.Modules.Length} code={options.Sig.Code.Length})";
        _log.Info($"host={host} port={port} sig={sigDesc} challenge_override=0x{options.ChallengeAnswerOverride:X8} force_override={options.ForceChallengeOverride} read_timeout={options.ReadTimeout}");

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host, port);
        var stream = tcp.GetStream();
        _log.Info($"TCP connected. local={tcp.Client.LocalEndPoint} remote={tcp.Client.RemoteEndPoint}");

        // 1. Receive SESSION_OFFER
        var reader = new FrameReader(stream);
        var offerFrame = await reader.ReadAsync()
            ?? throw new IOException("server closed before SESSION_OFFER");
        _log.Info($"S→C SESSION_OFFER: control={offerFrame.IsControl} opcode=0x{offerFrame.Opcode:X2} payload={offerFrame.Payload.Length}B");
        _log.Hex("OFFER body", offerFrame.Payload);

        // 2. Verify signature
        var verify = _verifier.Verify(offerFrame.Payload);
        _log.Info($"verify: valid={verify.Valid} operand={verify.Operand} signed_msg_len={verify.SignedMsgLen} scheme={verify.MatchedScheme}");
        if (!verify.Valid)
            throw new InvalidDataException($"OFFER signature did NOT verify: {verify.MatchedScheme}");

        // 3. Parse fields
        var parsed = OfferParser.Parse(offerFrame.Payload);
        _log.Info($"parsed: session_id=0x{parsed.SessionId:X4} operand={parsed.Operand} flags=0x{parsed.Flags:X2} key_slot={parsed.KeySlot}");
        _log.Info($"        fnv_off=0x{parsed.FnvOff:X4} fnv_len=0x{parsed.FnvLen:X4} challenge_type=0x{parsed.ChallengeType:X2}");
        _log.Info($"        challenge_buf={Convert.ToHexString(parsed.ChallengeBuf)} echo=0x{parsed.Echo:X8} unix_ts=0x{parsed.UnixTimestamp:X8}");

        // 4. Build SESSION_ACCEPT under the new spec (49-byte OAEP plaintext, marker=0x01)
        var builder = new SessionAcceptBuilder(_keyring)
        {
            Sig = options.Sig,
            ChallengeAnswerOverride = options.ChallengeAnswerOverride,
            ForceOverride = options.ForceChallengeOverride,
        };
        var built = builder.Build(parsed);
        _log.Info($"challenge_answer used: 0x{built.ChallengeAnswer:X8}  (source: {(options.Sig != null && !options.ForceChallengeOverride ? "ClientSig.Compute" : "override")})");
        _log.Info($"AES key (random): {Convert.ToHexString(built.AesKey)}");
        _log.Info($"AES initial nonce: {Convert.ToHexString(built.AesNonce)}");
        _log.Hex("OAEP plaintext (49B)", built.OaepPlaintext);
        _log.Hex("ACCEPT body (278B)", built.Body);
        var acceptFrame = SessionAcceptBuilder.ToFrame(built.Body);
        _log.Hex("ACCEPT frame (286B wire)", acceptFrame);

        // 5. Send ACCEPT
        await stream.WriteAsync(acceptFrame);
        _log.Info($"C→S sent SESSION_ACCEPT ({acceptFrame.Length}B)");

        // 6. Read whatever the server sends back. We don't send KEEP_ALIVE this iteration —
        //    streaming AES-GCM isn't implemented yet. Server should either:
        //      (a) hold the connection (ACCEPT good, server waiting for our first msg) — then idle-FIN at ~10s
        //      (b) FIN immediately (ACCEPT rejected — bad key_hash, bad challenge_answer, etc.)
        //      (c) send encrypted bytes (server speaks first)
        var buf = new byte[16384];
        int totalRead = 0;
        var startedAt = DateTimeOffset.UtcNow;
        using var cts = new CancellationTokenSource(options.ReadTimeout);
        try
        {
            while (totalRead < buf.Length)
            {
                var n = await stream.ReadAsync(buf.AsMemory(totalRead), cts.Token);
                if (n == 0)
                {
                    var elapsed = (DateTimeOffset.UtcNow - startedAt).TotalMilliseconds;
                    _log.Info($"server FIN'd after {totalRead}B received ({elapsed:F0}ms after we entered read window)");
                    break;
                }
                totalRead += n;
                _log.Info($"S→C read +{n}B (total {totalRead}B)");
            }
        }
        catch (OperationCanceledException)
        {
            _log.Info($"read window expired after {options.ReadTimeout}, total {totalRead}B received");
        }
        catch (IOException ex)
        {
            _log.Info($"read IOException: {ex.Message}");
        }

        if (totalRead == 0)
        {
            var elapsed = (DateTimeOffset.UtcNow - startedAt).TotalMilliseconds;
            if (elapsed < 1000)
                _log.Info($"RESULT: server FIN'd in {elapsed:F0}ms with no bytes — ACCEPT rejected (key_hash, challenge_answer, or layout wrong)");
            else if (elapsed < 5000)
                _log.Info($"RESULT: server FIN'd in {elapsed:F0}ms — likely ACCEPT rejected after some processing");
            else
                _log.Info($"RESULT: server held connection {elapsed:F0}ms then FIN'd or we timed out — STRONG positive: ACCEPT was structurally accepted, server idle-timed out waiting for our first encrypted frame");
            return;
        }

        var response = buf.AsSpan(0, totalRead);
        _log.Hex("response (raw)", response);
        InterpretResponse(response);
    }

    private void InterpretResponse(ReadOnlySpan<byte> response)
    {
        if (response.Length < 4) { _log.Info("response too short"); return; }
        var magic = BinaryPrimitives.ReadUInt16LittleEndian(response);
        _log.Info($"response[0..1] magic=0x{magic:X4}");
        if (magic == 0xF00D)
        {
            var rspLen = BinaryPrimitives.ReadUInt16LittleEndian(response[2..]);
            _log.Info($"response body_len={rspLen}");
            // We can't decrypt yet (no streaming GCM); just log the bytes.
            _log.Info("(no decrypt — streaming AES-GCM not yet implemented)");
        }
        else
        {
            _log.Info("non-0xF00D start; possibly fully-encrypted framing");
        }
    }

    public void DryRun(byte[] offerBody, ProbeOptions options)
    {
        _log.Info("--- LoginProbe.DryRun (no network) ---");
        _log.Hex("OFFER body (loaded from disk)", offerBody);

        var verify = _verifier.Verify(offerBody);
        _log.Info($"verify: valid={verify.Valid} operand={verify.Operand} scheme={verify.MatchedScheme}");
        if (!verify.Valid) { _log.Info("ABORT: OFFER did not verify"); return; }

        var parsed = OfferParser.Parse(offerBody);
        _log.Info($"parsed: session_id=0x{parsed.SessionId:X4} operand={parsed.Operand} fnv=({parsed.FnvOff},{parsed.FnvLen}) challenge_type=0x{parsed.ChallengeType:X2} echo=0x{parsed.Echo:X8} ts=0x{parsed.UnixTimestamp:X8}");

        var builder = new SessionAcceptBuilder(_keyring)
        {
            Sig = options.Sig,
            ChallengeAnswerOverride = options.ChallengeAnswerOverride,
            ForceOverride = options.ForceChallengeOverride,
        };
        var built = builder.Build(parsed);
        _log.Info($"challenge_answer: 0x{built.ChallengeAnswer:X8}");
        _log.Hex("OAEP plaintext", built.OaepPlaintext);
        _log.Hex("ACCEPT body", built.Body);
        var acceptFrame = SessionAcceptBuilder.ToFrame(built.Body);
        _log.Hex("ACCEPT frame", acceptFrame);
        _log.Info("--- dry-run complete (nothing sent) ---");
    }
}
