using System.Buffers.Binary;
using System.Security.Cryptography;

namespace OrcaleClient;

/// <summary>
/// Plain-text fields parsed out of a SESSION_OFFER body. We need these (operand,
/// session_id, IV, etc.) to construct a correctly-shaped SESSION_ACCEPT.
/// </summary>
public readonly record struct ParsedOffer(
    ushort SessionId,
    byte Operand,
    byte[] ProbableAesIv);

public static class OfferParser
{
    public static ParsedOffer Parse(ReadOnlySpan<byte> body)
    {
        if (body.Length < 0x2B)
            throw new ArgumentException($"body too short ({body.Length}B)");

        var sessionId = BinaryPrimitives.ReadUInt16LittleEndian(body[0x00..]);
        var operand = body[0x14];
        var iv = body[0x1B..0x2B].ToArray(); // 16 bytes — see WIRE_FORMAT.md §3 + §7
        return new ParsedOffer(sessionId, operand, iv);
    }
}

/// <summary>
/// Constructs a SESSION_ACCEPT frame body matching the layout derived from
/// kronos-project/moonlight's SessionAcceptMessage:
///
///   0x00  u16  reserved_start = 0
///   0x02  u32  timestamp_high = 0
///   0x06  u32  unix_timestamp_sec  (client wall clock)
///   0x0A  u32  milliseconds
///   0x0E  u16  session_id  (echoed from OFFER)
///   0x10  u32  signed_msg_len
///   0x14  ...  signed_msg = [optional 1-byte preamble][256-byte RSA-OAEP-SHA1 ciphertext]
///   end   u8   trailing_null = 0
///
/// The plaintext that gets RSA-OAEP-SHA1 encrypted is, per our working
/// hypothesis: the 16-byte random AES-128 session key (server supplies the IV
/// via OFFER). If the server rejects this we'll try [key][iv] (32 B) next.
/// </summary>
public sealed class SessionAcceptBuilder(Keyring keyring)
{
    public byte PreambleByte { get; init; } = 0x00;
    public bool IncludePreamble { get; init; } = true;

    public sealed record Built(byte[] Body, byte[] AesKey, byte[] PlaintextEncrypted);

    public Built Build(ParsedOffer offer)
    {
        if (!keyring.TryGet(offer.Operand, out var rsa))
            throw new InvalidOperationException($"operand {offer.Operand} not in keyring");

        // 1. Generate the AES session key
        var aesKey = RandomNumberGenerator.GetBytes(16);

        // 2. RSA-OAEP-SHA1 encrypt — what we send the server in signed_msg
        var ciphertext = rsa.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA1);
        if (ciphertext.Length != 256)
            throw new InvalidOperationException($"unexpected ciphertext length {ciphertext.Length}");

        var signedMsg = IncludePreamble
            ? new byte[1 + ciphertext.Length]
            : ciphertext.ToArray();
        if (IncludePreamble)
        {
            signedMsg[0] = PreambleByte;
            ciphertext.CopyTo(signedMsg, 1);
        }

        // 3. Frame body
        var totalLen = 0x14 + signedMsg.Length + 1; // header + signed_msg + trailing null
        var body = new byte[totalLen];
        var span = body.AsSpan();

        var nowUtc = DateTimeOffset.UtcNow;
        var unixSec = (uint)nowUtc.ToUnixTimeSeconds();
        var ms = (uint)(nowUtc.ToUnixTimeMilliseconds() % 1000);

        // 0x00 reserved_start = 0  (already zeroed)
        // 0x02 timestamp_high = 0  (already zeroed)
        BinaryPrimitives.WriteUInt32LittleEndian(span[0x06..], unixSec);
        BinaryPrimitives.WriteUInt32LittleEndian(span[0x0A..], ms);
        BinaryPrimitives.WriteUInt16LittleEndian(span[0x0E..], offer.SessionId);
        BinaryPrimitives.WriteUInt32LittleEndian(span[0x10..], (uint)signedMsg.Length);
        signedMsg.CopyTo(span[0x14..]);
        // span[end-1] trailing null = 0  (already zeroed)

        return new Built(Body: body, AesKey: aesKey, PlaintextEncrypted: aesKey);
    }

    /// <summary>
    /// Wraps the body in a 0xF00D control frame (opcode 5).
    /// Returns the bytes that would be sent over TCP.
    /// </summary>
    public static byte[] ToFrame(byte[] body)
    {
        // Frame body content for control: [is_control=1][opcode=5][reserved=0][payload...]
        var inner = new byte[4 + body.Length];
        inner[0] = 1;        // is_control
        inner[1] = 5;        // opcode SESSION_ACCEPT
        // inner[2..4] = 0    // reserved
        body.CopyTo(inner, 4);

        if (inner.Length < 0x8000)
        {
            // Small frame: [magic u16][len u16][inner...]
            var frame = new byte[4 + inner.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(frame, 0xF00D);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(2), (ushort)inner.Length);
            inner.CopyTo(frame, 4);
            return frame;
        }
        else
        {
            // Large frame: [magic][0x8000][u32 real-len][inner...]
            var frame = new byte[8 + inner.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(frame, 0xF00D);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(2), 0x8000);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(4), (uint)inner.Length);
            inner.CopyTo(frame, 8);
            return frame;
        }
    }
}
