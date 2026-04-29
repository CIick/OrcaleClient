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

    /// <summary>If true, attempt to send an encrypted KEEP_ALIVE after ACCEPT and decrypt the response.</summary>
    public bool SendKeepAlive { get; init; } = true;

    /// <summary>Override OAEP plaintext flags byte (default 0x08 per wizproxy; binary observed 0xE0).</summary>
    public byte? OaepFlags { get; init; }

    /// <summary>Override echo field with a constant (binary observed 0xB1F372C0 at this position).</summary>
    public uint? PostAnswerConst { get; init; }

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
            OaepFlags = options.OaepFlags ?? 0x08,
            PostAnswerConst = options.PostAnswerConst,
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

        // 5b. Set up post-handshake streaming AES-GCM for both directions.
        //     Per wizproxy: same (key, nonce); chunk_size differs by direction.
        using var clientTx = StreamingAesGcm.Client(built.AesKey, built.AesNonce);
        using var serverRx = StreamingAesGcm.Server(built.AesKey, built.AesNonce);
        _log.Info("post-handshake GCM contexts initialised (clientTx chunk=4096, serverRx chunk=65536)");

        // 5c. (Optionally) send an encrypted KEEP_ALIVE. KI's server expects a 6-byte body
        //     `(session_id u16, counter u32)` after the 4-byte inner header. The whole 10-byte
        //     inner frame is fed through the streaming encrypt; the on-wire framing remains
        //     0xF00D | length | ciphertext.
        if (options.SendKeepAlive)
        {
            var keepAliveInner = new byte[10];
            keepAliveInner[0] = 0x01;       // is_control
            keepAliveInner[1] = 0x03;       // KEEP_ALIVE
            // bytes 2-3: reserved (0)
            BinaryPrimitives.WriteUInt16LittleEndian(keepAliveInner.AsSpan(4), parsed.SessionId);
            BinaryPrimitives.WriteUInt32LittleEndian(keepAliveInner.AsSpan(6), (uint)(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() & 0xFFFFFFFF));
            _log.Hex("KEEP_ALIVE inner plaintext (10B)", keepAliveInner);
            var keepAliveCt = clientTx.Encrypt(keepAliveInner);
            _log.Hex("KEEP_ALIVE ciphertext (10B)", keepAliveCt);
            // Wrap: 0xF00D | u16 length(LE) | ciphertext
            var kaFrame = new byte[4 + keepAliveCt.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(kaFrame, 0xF00D);
            BinaryPrimitives.WriteUInt16LittleEndian(kaFrame.AsSpan(2), (ushort)keepAliveCt.Length);
            keepAliveCt.CopyTo(kaFrame, 4);
            _log.Hex("KEEP_ALIVE wire frame (14B)", kaFrame);
            await stream.WriteAsync(kaFrame);
            _log.Info($"C→S sent KEEP_ALIVE ({kaFrame.Length}B)");
        }

        // 6. Read whatever the server sends back. Possible outcomes:
        //   (a) server holds, idle-FINs ~10s — auth probably accepted, no encrypted reply yet
        //   (b) FIN immediately — ACCEPT rejected (bad key_hash / challenge / layout)
        //   (c) encrypted bytes — server replied (KEEP_ALIVE_RSP or similar). We try to decrypt.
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
        InterpretResponse(response, serverRx);
    }

    private void InterpretResponse(ReadOnlySpan<byte> response, StreamingAesGcm? serverRx)
    {
        if (response.Length < 4) { _log.Info("response too short"); return; }
        int pos = 0;
        int frameNo = 0;
        while (pos + 4 <= response.Length)
        {
            var magic = BinaryPrimitives.ReadUInt16LittleEndian(response[pos..]);
            if (magic != 0xF00D)
            {
                _log.Info($"non-0xF00D byte at offset {pos} (got 0x{magic:X4}); stopping");
                return;
            }
            var first = BinaryPrimitives.ReadUInt16LittleEndian(response[(pos + 2)..]);
            int bodyLen;
            int hdrLen;
            if (first == 0x8000)
            {
                if (pos + 8 > response.Length) { _log.Info("truncated extended-length header"); return; }
                bodyLen = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(response[(pos + 4)..]));
                hdrLen = 8;
            }
            else
            {
                bodyLen = first;
                hdrLen = 4;
            }
            if (pos + hdrLen + bodyLen > response.Length)
            {
                _log.Info($"frame#{frameNo}: declared body_len={bodyLen} but only {response.Length - pos - hdrLen}B remain");
                return;
            }
            var ciphertext = response.Slice(pos + hdrLen, bodyLen);
            _log.Info($"frame#{frameNo}: body_len={bodyLen}");
            if (serverRx is not null)
            {
                try
                {
                    var inner = serverRx.Decrypt(ciphertext);
                    _log.Hex($"  decrypted inner ({inner.Length}B)", inner);
                    if (inner.Length >= 4)
                    {
                        var isCtl = inner[0] != 0;
                        var op = inner[1];
                        var name = (isCtl, op) switch
                        {
                            (true, 0x00) => "SESSION_OFFER",
                            (true, 0x03) => "KEEP_ALIVE",
                            (true, 0x04) => "KEEP_ALIVE_RSP",
                            (true, 0x05) => "SESSION_ACCEPT",
                            _ => "?",
                        };
                        _log.Info($"  parsed: is_control={isCtl} opcode=0x{op:X2} ({name}) body={inner.Length - 4}B");
                    }
                }
                catch (Exception ex)
                {
                    _log.Info($"  decrypt failed: {ex.GetType().Name}: {ex.Message}");
                }
            }
            pos += hdrLen + bodyLen;
            frameNo++;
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
        _log.Info($"challenge_buf (12B): {Convert.ToHexString(parsed.ChallengeBuf)}");

        var builder = new SessionAcceptBuilder(_keyring)
        {
            Sig = options.Sig,
            ChallengeAnswerOverride = options.ChallengeAnswerOverride,
            ForceOverride = options.ForceChallengeOverride,
            OaepFlags = options.OaepFlags ?? 0x08,
            PostAnswerConst = options.PostAnswerConst,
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
