using System.Buffers.Binary;
using System.Security.Cryptography;

namespace OrcaleClient;

/// <summary>
/// Direction of an AES-GCM session pipe. Per netpack, increments differ:
///   ClientToServer: counter += 0x100 per message
///   ServerToClient: counter += 0x1000 per message
/// </summary>
public enum SessionDirection { ClientToServer, ServerToClient }

/// <summary>
/// Strategy for building the per-message 12-byte GCM nonce. The exact W101 scheme
/// is unverified at the byte level (see WIRE_FORMAT.md §7); this interface lets us
/// swap implementations once we observe real traffic via the live probe.
/// </summary>
public interface INonceStrategy
{
    byte[] BuildNonce(byte[] iv16, SessionDirection direction, ulong counter);
}

/// <summary>
/// Default working hypothesis: take the last 12 bytes of the 16-byte IV and
/// XOR-overlay a u64 counter into the trailing 8 bytes (big-endian, common
/// in CryptoPP). Per-direction stride applied externally by AesGcmSession.
/// </summary>
public sealed class Last12XorStrategy : INonceStrategy
{
    public byte[] BuildNonce(byte[] iv16, SessionDirection direction, ulong counter)
    {
        if (iv16.Length != 16) throw new ArgumentException("IV must be 16 bytes");
        var nonce = new byte[12];
        Array.Copy(iv16, 4, nonce, 0, 12);
        var ctrBytes = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(ctrBytes, counter);
        for (int i = 0; i < 8; i++) nonce[4 + i] ^= ctrBytes[i];
        return nonce;
    }
}

/// <summary>First 12 bytes of the IV with counter XOR'd into the trailing 8 bytes.</summary>
public sealed class First12XorStrategy : INonceStrategy
{
    public byte[] BuildNonce(byte[] iv16, SessionDirection direction, ulong counter)
    {
        if (iv16.Length != 16) throw new ArgumentException("IV must be 16 bytes");
        var nonce = new byte[12];
        Array.Copy(iv16, 0, nonce, 0, 12);
        var ctrBytes = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(ctrBytes, counter);
        for (int i = 0; i < 8; i++) nonce[4 + i] ^= ctrBytes[i];
        return nonce;
    }
}

/// <summary>
/// Treat the first 12 bytes of the IV as a u96-LE big-int "counter base" and
/// arithmetically ADD the per-message counter (no XOR). This matches CryptoPP's
/// CTR-mode increment style, which GCM internally uses. Common alternative
/// scheme — try if XOR variants don't validate.
/// </summary>
public sealed class IvAsCounterAddStrategy : INonceStrategy
{
    public byte[] BuildNonce(byte[] iv16, SessionDirection direction, ulong counter)
    {
        if (iv16.Length != 16) throw new ArgumentException("IV must be 16 bytes");
        var nonce = new byte[12];
        Array.Copy(iv16, 0, nonce, 0, 12);
        // Treat last 8 bytes of nonce as a u64 LE counter and ADD `counter` to it.
        ulong tail = BinaryPrimitives.ReadUInt64LittleEndian(nonce.AsSpan(4));
        unchecked { tail += counter; }
        BinaryPrimitives.WriteUInt64LittleEndian(nonce.AsSpan(4), tail);
        return nonce;
    }
}

/// <summary>
/// Pass the first 12 bytes of the 16-byte IV as a fixed nonce, with the per-message
/// counter going into the rightmost 4 bytes (big-endian) — matches CryptoPP GCM's
/// invocation field semantics from RFC 5116.
/// </summary>
public sealed class Iv8FixedCounter4Strategy : INonceStrategy
{
    public byte[] BuildNonce(byte[] iv16, SessionDirection direction, ulong counter)
    {
        if (iv16.Length != 16) throw new ArgumentException("IV must be 16 bytes");
        var nonce = new byte[12];
        Array.Copy(iv16, 0, nonce, 0, 8);
        BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(8), (uint)counter);
        return nonce;
    }
}

public static class NonceStrategies
{
    public static INonceStrategy ByName(string name) => name.ToLowerInvariant() switch
    {
        "last12" or "last12-xor" => new Last12XorStrategy(),
        "first12" or "first12-xor" => new First12XorStrategy(),
        "iv-counter-add" => new IvAsCounterAddStrategy(),
        "iv8-counter4" => new Iv8FixedCounter4Strategy(),
        _ => throw new ArgumentException($"unknown nonce strategy '{name}'. Known: last12, first12, iv-counter-add, iv8-counter4"),
    };

    public static IEnumerable<string> All => new[] { "last12", "first12", "iv-counter-add", "iv8-counter4" };
}

/// <summary>
/// Encrypt/decrypt one direction of a Wizard101 AES-GCM session.
///
/// Known facts (CONFIRMED via netpack):
///   - Algorithm: AES-128-GCM (CryptoPP 8.2.0 server-side)
///   - Counter increments: C2S +0x100/msg, S2C +0x1000/msg
/// Working hypothesis (UNVERIFIED — iterate via live probe):
///   - 12-byte nonce derived from the 16-byte IV in SESSION_OFFER 0x1B-0x2A
///   - GCM tag is appended to ciphertext (standard layout)
///   - No AAD
/// </summary>
public sealed class AesGcmSession : IDisposable
{
    private readonly AesGcm _aes;
    private readonly byte[] _iv16;
    private readonly SessionDirection _direction;
    private readonly INonceStrategy _strategy;
    private ulong _counter;

    public const int TagSize = 16;

    public AesGcmSession(byte[] aesKey16, byte[] iv16, SessionDirection direction, INonceStrategy? strategy = null)
    {
        if (aesKey16.Length != 16) throw new ArgumentException("AES key must be 16 bytes");
        if (iv16.Length != 16) throw new ArgumentException("IV must be 16 bytes");
        _aes = new AesGcm(aesKey16, TagSize);
        _iv16 = iv16;
        _direction = direction;
        _strategy = strategy ?? new Last12XorStrategy();
        _counter = 0;
    }

    private ulong AdvanceCounter()
    {
        var c = _counter;
        _counter += _direction == SessionDirection.ClientToServer ? 0x100UL : 0x1000UL;
        return c;
    }

    /// <summary>Encrypt `plaintext`. Returns ciphertext || tag (TagSize bytes appended).</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        var nonce = _strategy.BuildNonce(_iv16, _direction, AdvanceCounter());
        var output = new byte[plaintext.Length + TagSize];
        var ct = output.AsSpan(0, plaintext.Length);
        var tag = output.AsSpan(plaintext.Length, TagSize);
        _aes.Encrypt(nonce, plaintext, ct, tag);
        return output;
    }

    /// <summary>Decrypt `ciphertext_with_tag` (last TagSize bytes are the GCM tag).</summary>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertextWithTag)
    {
        if (ciphertextWithTag.Length < TagSize) throw new ArgumentException("input too short for GCM tag");
        var nonce = _strategy.BuildNonce(_iv16, _direction, AdvanceCounter());
        var ctLen = ciphertextWithTag.Length - TagSize;
        var ct = ciphertextWithTag[..ctLen];
        var tag = ciphertextWithTag[ctLen..];
        var plaintext = new byte[ctLen];
        _aes.Decrypt(nonce, ct, tag, plaintext);
        return plaintext;
    }

    public void Dispose() => _aes.Dispose();
}
