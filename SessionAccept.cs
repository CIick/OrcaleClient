using System.Buffers.Binary;
using System.Security.Cryptography;

namespace OrcaleClient;

/// <summary>
/// Parsed SESSION_OFFER, with the field names matching wizproxy's SignedMessage struct
/// (which itself was reverse-engineered from real W101 traffic).
/// </summary>
public readonly record struct ParsedOffer(
    ushort SessionId,
    uint UnixTimestamp,
    uint Milliseconds,
    byte Flags,
    byte KeySlot,
    byte Operand,           // == "key_mask" in wizproxy
    ushort FnvOff,
    ushort FnvLen,
    byte ChallengeType,     // 0xF1 = ClientSig challenge
    byte[] ChallengeBuf,    // 12 bytes
    uint Echo);

public static class OfferParser
{
    /// <summary>
    /// Parse a 300-byte SESSION_OFFER body (the bytes after the 0xF00D frame header
    /// AND the 4-byte body header is_control/opcode/reserved). Field offsets are
    /// relative to the first byte of the OFFER payload, which starts at body[4].
    /// </summary>
    public static ParsedOffer Parse(ReadOnlySpan<byte> payload)
    {
        // `payload` here is the OFFER PAYLOAD (Frame.Payload), already stripped of
        // the 4-byte is_control/opcode/reserved header. session_id sits at offset 0.
        if (payload.Length < 0x127)
            throw new ArgumentException($"OFFER payload too short ({payload.Length}B)");

        var sessionId = BinaryPrimitives.ReadUInt16LittleEndian(payload);
        var unixTs = BinaryPrimitives.ReadUInt32LittleEndian(payload[6..]);
        var ms = BinaryPrimitives.ReadUInt32LittleEndian(payload[10..]);
        var signedMsgLen = BinaryPrimitives.ReadUInt32LittleEndian(payload[14..]);
        if (signedMsgLen != 281)
            throw new InvalidDataException($"unexpected signed_msg_len {signedMsgLen}, expected 281");

        // signed_data is the first 25 bytes of signed_msg, which starts at payload[18]
        var sd = payload[18..];
        var flags = sd[0];
        var keySlot = sd[1];
        var operand = sd[2];
        var challengeLen = sd[3];
        if (challengeLen != 17)
            throw new InvalidDataException($"unexpected challenge_len {challengeLen}, expected 17");

        var challenge = sd[4..21]; // 17 bytes
        var fnvOff = BinaryPrimitives.ReadUInt16LittleEndian(challenge);
        var fnvLen = BinaryPrimitives.ReadUInt16LittleEndian(challenge[2..]);
        var challengeType = challenge[4];
        var challengeBuf = challenge[5..17].ToArray(); // 12 bytes
        var echo = BinaryPrimitives.ReadUInt32LittleEndian(sd[21..]); // u32 at signed_data[21..25]

        return new ParsedOffer(
            SessionId: sessionId,
            UnixTimestamp: unixTs,
            Milliseconds: ms,
            Flags: flags,
            KeySlot: keySlot,
            Operand: operand,
            FnvOff: fnvOff,
            FnvLen: fnvLen,
            ChallengeType: challengeType,
            ChallengeBuf: challengeBuf,
            Echo: echo);
    }
}

public sealed class SessionAcceptBuilder(Keyring keyring)
{
    /// <summary>
    /// Result of building a SESSION_ACCEPT. AesKey + AesNonce are exposed so the
    /// caller can set up the post-handshake AES-GCM session pipe.
    /// </summary>
    public sealed record Built(byte[] Body, byte[] AesKey, byte[] AesNonce, byte[] OaepPlaintext, uint ChallengeAnswer);

    /// <summary>
    /// ClientSig used to compute the per-OFFER `challenge_answer`. When set,
    /// Build() derives the answer from the OFFER's challenge_buf via
    /// ClientSigChallenge.Compute. When null, falls back to ChallengeAnswerOverride.
    /// </summary>
    public ClientSig? Sig { get; init; }

    /// <summary>
    /// Manual override for the challenge_answer (only used if Sig is null,
    /// or when forced via ForceOverride). Useful for negative tests
    /// (e.g. ChallengeAnswerOverride=0 to confirm the server rejects).
    /// </summary>
    public uint ChallengeAnswerOverride { get; init; } = 0;

    /// <summary>If true, ChallengeAnswerOverride is used even when Sig is set.</summary>
    public bool ForceOverride { get; init; } = false;

    /// <summary>OAEP plaintext flags byte. wizproxy says 0x08; live binary writes 0xE0. Default = 0x08.</summary>
    public byte OaepFlags { get; init; } = 0x08;

    /// <summary>If non-null, use this value at OAEP plaintext bytes 21-24 (after the 4-byte answer).
    /// CE BPs revealed a constant 0xB1F372C0 written at this position in the live binary.
    /// When unset, the original wizproxy layout uses bytes 21-24 as part of the AES key.</summary>
    public uint? PostAnswerConst { get; init; }

    public Built Build(ParsedOffer offer)
    {
        if (!keyring.TryGet(offer.Operand, out var rsa))
            throw new InvalidOperationException($"operand {offer.Operand} not in keyring");

        // 1. Compute key_hash = FNV-1a of the keyring's raw buffer slice
        if (offer.FnvOff + offer.FnvLen > keyring.RawBuf.Length)
            throw new InvalidDataException($"FNV slice [{offer.FnvOff}..{offer.FnvOff + offer.FnvLen}] outside RawBuf len {keyring.RawBuf.Length}");
        var keyHash = Keyring.Fnv1a(keyring.RawBuf.AsSpan(offer.FnvOff, offer.FnvLen));

        // 2. Generate fresh AES-128 key + initial nonce (16 B each)
        var aesKey = RandomNumberGenerator.GetBytes(16);
        var aesNonce = RandomNumberGenerator.GetBytes(16);

        // 2b. Compute challenge_answer. Real client uses ClientSigChallenge.Compute over
        //     the OFFER's 12-byte challenge_buf (control_mask, spec, key) + ClientSig static.
        //     Override allows negative testing.
        uint challengeAnswer;
        if (Sig is not null && !ForceOverride)
            challengeAnswer = ClientSigChallenge.Compute(Sig, offer.ChallengeBuf);
        else
            challengeAnswer = ChallengeAnswerOverride;

        // 3. Build the 49-byte OAEP plaintext.
        //    Default per wizproxy's EncryptedMessage struct: < B I I I I 16s 16s >
        //    flags(1) | key_hash(4) | challenge_answer(4) | echo(4) | timestamp(4) | key(16) | nonce(16)
        var pt = new byte[49];
        pt[0] = OaepFlags;                                                             // wizproxy=0x08; binary writes 0xE0
        BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(1), keyHash);
        BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(5), challengeAnswer);
        BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(9), offer.Echo);
        BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(13), offer.UnixTimestamp);
        Array.Copy(aesKey, 0, pt, 17, 16);
        Array.Copy(aesNonce, 0, pt, 33, 16);
        // Optional override: if PostAnswerConst is set, replace 4 bytes at offset 9
        // (where wizproxy says echo lives) with the constant we observed in CE BPs.
        if (PostAnswerConst.HasValue)
            BinaryPrimitives.WriteUInt32LittleEndian(pt.AsSpan(9), PostAnswerConst.Value);

        // 4. RSA-OAEP-SHA1 encrypt (256-byte ciphertext)
        var ciphertext = rsa.Encrypt(pt, RSAEncryptionPadding.OaepSHA1);
        if (ciphertext.Length != 256)
            throw new InvalidOperationException($"unexpected ciphertext length {ciphertext.Length}");

        // 5. signed_msg = preamble byte + 256-byte ciphertext = 257 bytes
        //    Preamble byte was 0x01 in two real captures (decrypted via wizproxy MITM).
        var signedMsg = new byte[1 + 256];
        signedMsg[0] = 0x01;
        Array.Copy(ciphertext, 0, signedMsg, 1, 256);

        // 6. Build ACCEPT body (278 bytes total)
        //    + 0x00  u16  reserved_start = 0
        //    + 0x02  u32  timestamp_high = 0
        //    + 0x06  u32  unix_timestamp_sec
        //    + 0x0A  u32  milliseconds
        //    + 0x0E  u16  session_id (echoed)
        //    + 0x10  u32  signed_msg_len = 257
        //    + 0x14  N B  signed_msg
        //    + end   u8   trailing null
        var body = new byte[278];
        // Mirror OFFER's exact timestamp+milliseconds in the body wrapper. Server may
        // validate that the ACCEPT's wrapper timestamp matches what it sent, since
        // the OAEP plaintext also echoes these. Using local clock can produce a
        // 1-second skew that fails server-side checks.
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(0x06), offer.UnixTimestamp);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(0x0A), offer.Milliseconds);
        BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(0x0E), offer.SessionId);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(0x10), (uint)signedMsg.Length);
        signedMsg.CopyTo(body.AsSpan(0x14));
        // body[0x115] = 0 (trailing null)

        return new Built(body, aesKey, aesNonce, pt, challengeAnswer);
    }

    /// <summary>Wrap an ACCEPT body in a 0xF00D control frame (opcode 5).</summary>
    public static byte[] ToFrame(byte[] body)
    {
        var inner = new byte[4 + body.Length];
        inner[0] = 1;       // is_control
        inner[1] = 5;       // SESSION_ACCEPT
        body.CopyTo(inner, 4);
        if (inner.Length < 0x8000)
        {
            var frame = new byte[4 + inner.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(frame, 0xF00D);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(2), (ushort)inner.Length);
            inner.CopyTo(frame, 4);
            return frame;
        }
        else
        {
            var frame = new byte[8 + inner.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(frame, 0xF00D);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(2), 0x8000);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(4), (uint)inner.Length);
            inner.CopyTo(frame, 8);
            return frame;
        }
    }
}
