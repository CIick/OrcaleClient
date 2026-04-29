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

    /// <summary>Override KEEP_ALIVE counter value. If null, uses Unix ms (low 32 bits).</summary>
    public uint? KeepAliveCounter { get; init; }

    /// <summary>Override KEEP_ALIVE inner length (default 10). Test 6 (drop the inner-header padding) or other shapes.</summary>
    public int KeepAliveInnerLen { get; init; } = 10;

    /// <summary>If both Username and Password are set, the probe sends a real MSG_USER_AUTHEN_V3
    /// after the handshake instead of just KEEP_ALIVE / nothing.</summary>
    public string? Username { get; init; }
    public string? Password { get; init; }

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
public enum LoginOutcome { Unknown, AuthAccepted, AuthRejected, NoResponse, Error }

public sealed class LoginProbe
{
    private readonly Keyring _keyring;
    private readonly OfferVerifier _verifier;
    private readonly ProbeLogger _log;

    /// <summary>Outcome of the most recent RunAsync. Set during InterpretResponse.</summary>
    public LoginOutcome LastOutcome { get; private set; } = LoginOutcome.Unknown;
    /// <summary>If LastOutcome == AuthAccepted, the UserID returned by AUTHEN_RSP.</summary>
    public ulong LastUserId { get; private set; }
    /// <summary>If LastOutcome == AuthRejected, the Error code from AUTHEN_RSP.</summary>
    public int LastAuthError { get; private set; }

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
        // Match W101 binary's typical socket configuration (game client = low-latency).
        // Without this, .NET buffers small writes (Nagle's algorithm), which means our ACCEPT
        // and AUTH_V3 may be coalesced into a single TCP segment differently than W101 sends them.
        tcp.NoDelay = true;
        tcp.SendBufferSize = 0x10000;        // 64KB — typical Win game-client default
        tcp.ReceiveBufferSize = 0x10000;
        tcp.LingerState = new System.Net.Sockets.LingerOption(false, 0);
        await tcp.ConnectAsync(host, port);
        var stream = tcp.GetStream();
        _log.Info($"TCP connected. local={tcp.Client.LocalEndPoint} remote={tcp.Client.RemoteEndPoint}  (NoDelay={tcp.NoDelay})");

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
        await stream.FlushAsync();
        _log.Info($"C→S sent SESSION_ACCEPT ({acceptFrame.Length}B)");
        // No artificial delay — wire capture shows W101 binary sends AUTH_V3 only 38ms
        // after ACCEPT. Earlier 150ms delay was based on a stale netpack-derived guess.

        // 5b. Set up post-handshake streaming AES-GCM for both directions.
        //     Per wizproxy: same (key, nonce); chunk_size differs by direction.
        using var clientTx = StreamingAesGcm.Client(built.AesKey, built.AesNonce);
        using var serverRx = StreamingAesGcm.Server(built.AesKey, built.AesNonce);
        _log.Info("post-handshake GCM contexts initialised (clientTx chunk=4096, serverRx chunk=65536)");

        // 5c. If credentials are set, send a real MSG_USER_AUTHEN_V3 first. Otherwise (and if
        //     KEEP_ALIVE is enabled) send a KEEP_ALIVE. The Wirewalker captures show the real
        //     client sends MSG_USER_AUTHEN_V3 as the very first encrypted frame post-ACCEPT.
        if (options.Username != null && options.Password != null)
        {
            var rec1 = RecordEncryption.BuildRec1(
                options.Username,
                options.Password,
                parsed.SessionId,
                parsed.UnixTimestamp,
                parsed.Operand,
                parsed.Milliseconds);
            _log.Info($"Rec1 built ({rec1.Length}B): {Convert.ToHexString(rec1.AsSpan(0, Math.Min(32, rec1.Length)))}...");

            // Real values captured from CE BPs at FUN_142517770 (login fn) — these are
            // constant per binary version + machine. CRC is the build-time game-file checksum
            // list, MachineID/PatchClientID are derived from this user's machine.
            const string capturedCrc = "1=3203564960,2=2109535070,5=3071859612,7=2852813444,8=2854412168,9=192199685,12=3359995656,15=1960191689,16=731436929,19=4090544079,25=4181768823,40=2300741678,41=2337777238,42=165793180,43=1749696153,44=1922082455,45=2405748395,46=1674095368,47=1689150330,50=3017057496,51=2236992667,52=2050688699,53=2206442852,54=2762597292,55=2485518604,56=2754442532,57=1031595953,";

            var authMsg = MsgUserAuthenV3.Build(
                rec1,
                version: "W.1.600.11",                 // captured from binary (NOT W.1.600.1)
                revision: "r798027.Wizard_1_600",      // captured from binary stack ref (NOT r796858)
                dataRevision: "r798027.Wizard_1_600",
                crc: capturedCrc,
                machineId: 213019032695097UL,                      // 0xC1BD5BC63139 — captured via netpack
                locale: "en-US",
                patchClientId: "{A8E42D79-126C-4455-8435-D927559074D9}:{E51C05A7DFEBC352082AB15F32CDF728}",
                isSteamPatcher: 0,
                consoleType: 0,
                platformChatId: "",
                steamId: "0",
                steamAuthTicket: "");

            _log.Hex($"MSG_USER_AUTHEN_V3 inner ({authMsg.Length}B)", authMsg);
            // Post-handshake stream is FULLY encrypted: the 0xF00D + length wrapper is part
            // of the plaintext fed into streaming GCM, not a cleartext header. Verified by
            // XOR-diffing wire bytes of two W101 messages: keystream prefix `60 50 5e 13`
            // implies plaintext `0d f0 ?? ??` = F00D framing for both AUTH and AUTH_RSP.
            var authPlaintext = new byte[4 + authMsg.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(authPlaintext, 0xF00D);
            BinaryPrimitives.WriteUInt16LittleEndian(authPlaintext.AsSpan(2), (ushort)authMsg.Length);
            authMsg.CopyTo(authPlaintext, 4);
            _log.Hex($"AUTH plaintext frame (F00D-wrapped, {authPlaintext.Length}B)", authPlaintext.AsSpan(0, Math.Min(32, authPlaintext.Length)).ToArray());
            var authFrame = clientTx.Encrypt(authPlaintext);
            await stream.WriteAsync(authFrame);
            _log.Info($"C→S sent MSG_USER_AUTHEN_V3 ({authFrame.Length}B wire, fully encrypted)");
        }
        else if (options.SendKeepAlive)
        {
            // KEEP_ALIVE format from wizproxy/extra/kinp-wireshark.lua (client→server):
            //   inner header (4B): is_control=0x01, opcode=0x03 (KEEP_ALIVE), reserved=0x0000
            //   body (6B): u16 session_id, u16 millis, u16 session_minutes
            var keepAliveInner = new byte[10];
            keepAliveInner[0] = 0x01;       // is_control
            keepAliveInner[1] = 0x03;       // KEEP_ALIVE opcode
            // bytes 2-3 inside inner header are reserved (0)
            BinaryPrimitives.WriteUInt16LittleEndian(keepAliveInner.AsSpan(4), parsed.SessionId);
            BinaryPrimitives.WriteUInt16LittleEndian(keepAliveInner.AsSpan(6),
                (ushort)(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() % 60000));   // millis (u16, wraps at 60s)
            BinaryPrimitives.WriteUInt16LittleEndian(keepAliveInner.AsSpan(8), 0);   // session_minutes = 0 (just started)
            _log.Hex("KEEP_ALIVE inner plaintext (10B)", keepAliveInner);
            // F00D framing is encrypted as part of the streaming GCM plaintext (see AUTH_V3 above).
            var kaPlaintext = new byte[4 + keepAliveInner.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(kaPlaintext, 0xF00D);
            BinaryPrimitives.WriteUInt16LittleEndian(kaPlaintext.AsSpan(2), (ushort)keepAliveInner.Length);
            keepAliveInner.CopyTo(kaPlaintext, 4);
            _log.Hex("KEEP_ALIVE plaintext frame (F00D-wrapped, 14B)", kaPlaintext);
            var kaFrame = clientTx.Encrypt(kaPlaintext);
            _log.Hex("KEEP_ALIVE wire frame (14B, fully encrypted)", kaFrame);
            await stream.WriteAsync(kaFrame);
            _log.Info($"C→S sent KEEP_ALIVE ({kaFrame.Length}B wire)");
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
        if (serverRx is null)
        {
            _log.Info("no serverRx context; cannot decrypt post-handshake stream");
            return;
        }

        // Post-handshake stream is fully encrypted: F00D framing lives inside the plaintext.
        // Decrypt the full wire blob first, then walk frames in plaintext.
        byte[] plaintext;
        try
        {
            plaintext = serverRx.Decrypt(response);
        }
        catch (Exception ex)
        {
            _log.Info($"server stream decrypt failed: {ex.GetType().Name}: {ex.Message}");
            return;
        }
        _log.Hex($"server plaintext stream ({plaintext.Length}B)", plaintext);

        int pos = 0;
        int frameNo = 0;
        var pt = (ReadOnlySpan<byte>)plaintext;
        while (pos + 4 <= pt.Length)
        {
            var magic = BinaryPrimitives.ReadUInt16LittleEndian(pt[pos..]);
            if (magic != 0xF00D)
            {
                _log.Info($"non-0xF00D byte at plaintext offset {pos} (got 0x{magic:X4}); stopping");
                return;
            }
            var first = BinaryPrimitives.ReadUInt16LittleEndian(pt[(pos + 2)..]);
            int bodyLen;
            int hdrLen;
            if (first == 0x8000)
            {
                if (pos + 8 > pt.Length) { _log.Info("truncated extended-length header"); return; }
                bodyLen = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(pt[(pos + 4)..]));
                hdrLen = 8;
            }
            else
            {
                bodyLen = first;
                hdrLen = 4;
            }
            if (pos + hdrLen + bodyLen > pt.Length)
            {
                _log.Info($"frame#{frameNo}: declared body_len={bodyLen} but only {pt.Length - pos - hdrLen}B remain");
                return;
            }
            var inner = pt.Slice(pos + hdrLen, bodyLen);
            _log.Info($"frame#{frameNo}: body_len={bodyLen}");
            _log.Hex($"  inner ({inner.Length}B)", inner.ToArray());
            if (inner.Length >= 4)
            {
                var isCtl = inner[0] != 0;
                var ctlOp = inner[1];
                // For DATA frames the DML message lives at inner[4]=svc, inner[5]=msg.
                byte svc = 0, dmlMsg = 0;
                if (!isCtl && inner.Length >= 6) { svc = inner[4]; dmlMsg = inner[5]; }
                string name = isCtl
                    ? ctlOp switch
                    {
                        0x00 => "SESSION_OFFER",
                        0x03 => "KEEP_ALIVE",
                        0x04 => "KEEP_ALIVE_RSP",
                        0x05 => "SESSION_ACCEPT",
                        _ => "?",
                    }
                    : (svc, dmlMsg) switch
                    {
                        (7, 0x0E) => "MSG_USER_AUTHEN_RSP",
                        (7, 0x14) => "MSG_USER_ADMIT_IND",
                        (7, 0x0C) => "MSG_STARTCHARACTERLIST",
                        (7, 0x01) => "MSG_CHARACTERINFO",
                        (7, 0x02) => "MSG_CHARACTERLIST",
                        _ => "?",
                    };
                _log.Info($"  parsed: is_control={isCtl} ctl_op=0x{ctlOp:X2} svc=0x{svc:X2} msg=0x{dmlMsg:X2} ({name}) body={inner.Length - 4}B");

                // Detect login outcome from AUTHEN_RSP. Layout after the 4B inner header:
                //   [svc=07][msg=0E][u16 declared_len][INT Error][GID UserID]...
                if (!isCtl && svc == 7 && dmlMsg == 0x0E && inner.Length >= 8 + 4 + 8)
                {
                    LastAuthError = BinaryPrimitives.ReadInt32LittleEndian(inner[8..]);
                    LastUserId   = BinaryPrimitives.ReadUInt64LittleEndian(inner[12..]);
                    LastOutcome  = LastAuthError == 0 ? LoginOutcome.AuthAccepted : LoginOutcome.AuthRejected;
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
