using System.Buffers.Binary;
using System.Security.Cryptography;

namespace OrcaleClient;

/// <summary>
/// Wizard101 post-handshake streaming AES-128-GCM, per `wizproxy/crypto/aes.py`.
///
/// Manual implementation because:
///   - System.Security.Cryptography.AesGcm is one-shot (encrypt full plaintext + tag at once),
///     and only supports 12-byte nonces. W101 uses 16-byte nonces (J0 derived via GHASH).
///   - BouncyCastle.Cryptography's GcmBlockCipher buffers partial blocks (no byte-level
///     streaming output), but the W101 wire format produces ciphertext byte-by-byte
///     (length matches plaintext 1:1 except across rotation points).
///
/// Architecture:
///   - Single AES-GCM context per direction; plaintext flows through the CTR keystream.
///   - GHASH state accumulates over ciphertext bytes for the eventual tag.
///   - Within a chunk: ciphertext_byte = plaintext_byte XOR keystream_byte. No tag emitted.
///   - At chunk boundary: emit 16-byte tag + 16-byte fresh nonce inline; reset state.
///
/// CONFIRMED constants:
///   - chunk_size: client = 0x100 * 16 = 4096; server = 0x1000 * 16 = 65536
///   - 16-byte initial nonce from OAEP plaintext (no truncation)
///   - GCM standard polynomial x^128 + x^7 + x^2 + x + 1
/// </summary>
public sealed class StreamingAesGcm : IDisposable
{
    public const int NonceSize = 16;
    public const int TagSize = 16;
    public const int ClientChunk = 0x100 * 16;
    public const int ServerChunk = 0x1000 * 16;

    private readonly byte[] _key;
    private readonly int _chunkSize;
    private Aes _aes;
    private ICryptoTransform _ecb;
    private byte[] _h;                       // GHASH key = AES_K(0^128)
    private byte[] _j0;                      // J0 = GHASH(IV || 0^64 || [128]_64) for 16-byte IV
    private byte[] _keystreamBlock = new byte[16];
    private int _keystreamPos = 16;          // 16 forces regeneration on first byte
    private uint _ctr = 1;                   // GCM plaintext counter starts at J0 + 1
    private byte[] _ghash = new byte[16];    // running GHASH state (over ciphertext)
    private byte[] _ghashPartial = new byte[16];
    private int _ghashFill = 0;              // bytes accumulated into _ghashPartial
    private int _ghashTotalBytes = 0;        // total ciphertext bytes consumed (for length-block at finalize)
    private int _processedThisChunk = 0;

    public StreamingAesGcm(byte[] key, byte[] nonce16, int chunkSize)
    {
        if (key.Length != 16) throw new ArgumentException("AES-128 key must be 16 bytes");
        if (nonce16.Length != NonceSize) throw new ArgumentException("nonce must be 16 bytes");
        _key = key;
        _chunkSize = chunkSize;
        _aes = Aes.Create();
        _aes.Mode = CipherMode.ECB;
        _aes.Padding = PaddingMode.None;
        _aes.Key = key;
        _ecb = _aes.CreateEncryptor();
        _h = AesEcbBlock(new byte[16]);
        _j0 = ComputeJ0(nonce16);
    }

    public static StreamingAesGcm Client(byte[] key, byte[] nonce) => new(key, nonce, ClientChunk);
    public static StreamingAesGcm Server(byte[] key, byte[] nonce) => new(key, nonce, ServerChunk);

    /// <summary>
    /// Process plaintext → ciphertext (or vice versa, since CTR is symmetric).
    /// `forEncrypt` controls whether the GHASH state is updated over output bytes
    /// (encrypt: ciphertext) or input bytes (decrypt: same ciphertext).
    /// </summary>
    public byte[] Process(ReadOnlySpan<byte> data, bool forEncrypt)
    {
        var output = new byte[data.Length];
        for (int i = 0; i < data.Length; i++)
        {
            if (_keystreamPos >= 16)
            {
                _keystreamBlock = AesEcbBlock(MakeCounterBlock(_ctr));
                _ctr++;
                _keystreamPos = 0;
            }
            byte ks = _keystreamBlock[_keystreamPos++];
            byte outByte = (byte)(data[i] ^ ks);
            output[i] = outByte;
            // GHASH absorbs CIPHERTEXT bytes (same on both sides):
            //   when encrypting, ciphertext is `output`
            //   when decrypting, ciphertext is `data` (input)
            byte ctByte = forEncrypt ? outByte : data[i];
            _ghashPartial[_ghashFill++] = ctByte;
            _ghashTotalBytes++;
            if (_ghashFill == 16)
            {
                _ghash = GhashStep(_ghash, _ghashPartial);
                _ghashFill = 0;
            }
            _processedThisChunk++;
            if (_processedThisChunk == _chunkSize)
                throw new InvalidOperationException(
                    "chunk rotation not yet implemented in StreamingAesGcm. "
                    + "Will be needed after sustained bidirectional traffic; first message exchange should not hit it.");
        }
        return output;
    }

    public byte[] Encrypt(ReadOnlySpan<byte> plaintext) => Process(plaintext, forEncrypt: true);
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext) => Process(ciphertext, forEncrypt: false);

    /// <summary>
    /// Compute the GCM tag at the current state without resetting. Used at chunk
    /// boundary or as a sanity check. NOTE: not normally called for partial-chunk
    /// frames — those don't emit a tag on the wire.
    /// </summary>
    public byte[] PeekTag(int aadLenBits = 0, int? overrideCtBitLen = null)
    {
        // Pad partial block with zeros (per GHASH spec) without consuming state
        var ghashCopy = (byte[])_ghash.Clone();
        if (_ghashFill > 0)
        {
            var padded = new byte[16];
            Array.Copy(_ghashPartial, padded, _ghashFill);
            ghashCopy = GhashStep(ghashCopy, padded);
        }
        // length block: aad_len_bits (u64-be) || ct_len_bits (u64-be)
        var lenBlock = new byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(lenBlock.AsSpan(0), (ulong)aadLenBits);
        BinaryPrimitives.WriteUInt64BigEndian(lenBlock.AsSpan(8), (ulong)(overrideCtBitLen ?? (_ghashTotalBytes * 8)));
        ghashCopy = GhashStep(ghashCopy, lenBlock);
        // tag = GHASH XOR AES_K(J0)
        var ej0 = AesEcbBlock(MakeCounterBlock(0));
        var tag = new byte[16];
        for (int i = 0; i < 16; i++) tag[i] = (byte)(ghashCopy[i] ^ ej0[i]);
        return tag;
    }

    private byte[] MakeCounterBlock(uint counter)
    {
        var b = new byte[16];
        Array.Copy(_j0, b, 16);
        // GCM counter goes in the low 32 bits of the 16-byte counter block, big-endian
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(12), BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(12)) + counter);
        return b;
    }

    private byte[] AesEcbBlock(byte[] input)
    {
        var output = new byte[16];
        _ecb.TransformBlock(input, 0, 16, output, 0);
        return output;
    }

    /// <summary>For 16-byte (128-bit) IV: J0 = GHASH_H(IV || 0^64 || [128]_64).</summary>
    private byte[] ComputeJ0(byte[] iv16)
    {
        var state = new byte[16];
        state = GhashStep(state, iv16);
        var lenBlock = new byte[16];
        // bit length 128 = 0x80, encoded as u64-be in the LAST 8 bytes
        BinaryPrimitives.WriteUInt64BigEndian(lenBlock.AsSpan(8), 128);
        state = GhashStep(state, lenBlock);
        return state;
    }

    /// <summary>GHASH step: state = (state XOR block) ⊗ H in GF(2^128).</summary>
    private byte[] GhashStep(byte[] state, byte[] block)
    {
        var x = new byte[16];
        for (int i = 0; i < 16; i++) x[i] = (byte)(state[i] ^ block[i]);
        return GfMultiply(x, _h);
    }

    /// <summary>GF(2^128) multiplication with polynomial x^128 + x^7 + x^2 + x + 1.</summary>
    private static byte[] GfMultiply(byte[] x, byte[] y)
    {
        var z = new byte[16];
        var v = (byte[])y.Clone();
        for (int bitIdx = 0; bitIdx < 128; bitIdx++)
        {
            int byteIdx = bitIdx / 8;
            int shift = 7 - (bitIdx % 8);
            if (((x[byteIdx] >> shift) & 1) != 0)
                for (int j = 0; j < 16; j++) z[j] ^= v[j];
            // v = v >> 1, with reduction if LSB was set
            bool lsbSet = (v[15] & 1) != 0;
            for (int j = 15; j > 0; j--)
                v[j] = (byte)((v[j] >> 1) | ((v[j - 1] & 1) << 7));
            v[0] >>= 1;
            if (lsbSet) v[0] ^= 0xE1;  // 0xE1 = high byte of x^128 reduction polynomial (after bit-reversal)
        }
        return z;
    }

    public void Dispose()
    {
        _ecb?.Dispose();
        _aes?.Dispose();
    }
}
