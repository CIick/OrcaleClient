using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace OrcaleClient;

/// <summary>
/// Wizard101 MSG_USER_AUTHEN_V3 "Rec1" credential record encryption.
///
/// Reverse-engineered from r796858 GameClient::AppSessionEstablished
/// (FUN_1416b3270) and the chain FUN_142517430 → FUN_142517770. The W101
/// binary tries to load HA.dll's HashPassword/SecondaryEncrypt exports;
/// when HA.dll is missing it falls back to the internal implementations
/// (FUN_1425184f0 / FUN_142518560) which we've decompiled and matched
/// to standard primitives.
///
/// Pipeline (matches FUN_142517430 + FUN_142517770):
///   1. hashed_pw  = SHA-512(password) → base64 (88-char STR)   [HashPassword]
///   2. metadata   = sprintf("%u%u%u", session_id, timestamp, MILLISECONDS)
///   3. intermed   = SHA-512(hashed_pw_b64 || metadata) → base64 [SecondaryEncrypt]
///   4. plaintext  = sprintf("%u %s %s", session_id, username, intermediate)
///   5. key1       = base sequence 0x17..0x36 with sid/ts/MILLISECONDS bytes spliced in
///   6. iv         = fixed descending sequence 0xB6..0xA7 (16 bytes; bytes 16-31 unused)
///   7. ciphertext = Twofish-OFB(key1, iv).Process(plaintext)
///   8. Rec1       = ciphertext (variable length, ~102B for typical inputs)
///
/// CRITICAL: the third int in steps 2 & 5 is OFFER.Milliseconds (u32 at OFFER+0x0A),
/// NOT OFFER.Operand (u8 at OFFER+0x14). Wizproxy's "operand" / "key_mask" naming
/// for this slot was misleading. Verified via CE BP at the binary's %u%u%u sprintf
/// call site — captured R15D values of 433 and 570 (3-digit, fits ms range 0-999;
/// can't be u8 operand). Operand IS still parsed from the OFFER but only used for
/// keyring-slot selection (which RSA pubkey to use for OAEP).
/// </summary>
public static class RecordEncryption
{
    /// <summary>Build the 32-byte Twofish key for a given (sid, ts, operand). Mirrors the
    /// byte-splicing pattern in FUN_142517770.</summary>
    public static byte[] DeriveKey1(uint sessionId, uint unixTimestamp, uint operand)
    {
        // Base sequence: 0x17, 0x18, ..., 0x36 (32 bytes ascending)
        var key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte)(0x17 + i);

        // Splice session_id (treated as u32, but only low bytes matter for u16 sids)
        key[4] = (byte)sessionId;                  // sid byte 0 (low)
        key[5] = (byte)(sessionId >> 16);          // sid byte 2 (typically 0 for u16)
        key[6] = (byte)(sessionId >> 8);           // sid byte 1

        // Splice timestamp (u32) — note non-sequential offsets per binary
        key[8]  = (byte)unixTimestamp;             // ts byte 0
        key[9]  = (byte)(unixTimestamp >> 16);     // ts byte 2
        key[12] = (byte)(unixTimestamp >> 8);      // ts byte 1
        key[13] = (byte)(unixTimestamp >> 24);     // ts byte 3

        // Splice operand (u32, only low 2 bytes used)
        key[14] = (byte)operand;
        key[15] = (byte)(operand >> 8);

        return key;
    }

    /// <summary>Fixed Twofish IV: 32 bytes descending from 0xB6 to 0x97. The block size is
    /// 16 bytes so only bytes 0..15 are used, but we reproduce all 32 to match the binary
    /// exactly in case any unhashed structure leaks via memory.</summary>
    public static byte[] FixedKey2()
    {
        var iv = new byte[32];
        for (int i = 0; i < 32; i++) iv[i] = (byte)(0xB6 - i);   // 0xB6, 0xB5, ..., 0x97
        return iv;
    }

    /// <summary>HashPassword: SHA-512 of the UTF-8 password, BASE64-encoded as a string. The W101
    /// binary's HashPassword (FUN_1425184f0 → SHA-512 + FUN_1425a01a0 base64 wrapper) returns the
    /// hash as a base64 STR, not raw bytes. Verified via CE BP capture of FUN_142517770 inputs:
    /// the `intermediate` arg arrives as 88-char base64 of a 64-byte SHA-512 digest.</summary>
    public static string HashPassword(string password)
    {
        var sha = SHA512.HashData(Encoding.UTF8.GetBytes(password));
        return Convert.ToBase64String(sha);
    }

    /// <summary>SecondaryEncrypt: SHA-512 of (hashed_pw_b64_bytes || metadata) → base64-encoded.
    /// Metadata is sprintf("%u%u%u", sessionId, timestamp, milliseconds) decimal-string concatenation.
    /// The first arg (hashedPassword) is the BASE64 STRING from HashPassword, treated as raw
    /// UTF-8 bytes when fed into SHA-512.
    ///
    /// IMPORTANT: third metadata int is the OFFER's MILLISECONDS field (u32 at OFFER+0x0A),
    /// NOT the operand. Verified via CE BP at the binary's %u%u%u sprintf call site:
    /// captured value 0x1B1 (433) cannot be operand (u8 ≤255) — it's OFFER.Milliseconds.
    /// Wizproxy's "operand" naming for this slot was misleading.</summary>
    public static string SecondaryEncrypt(string hashedPassword, uint sessionId, uint unixTimestamp, uint milliseconds)
    {
        var hashB64Bytes = Encoding.UTF8.GetBytes(hashedPassword);
        var metadata = $"{sessionId}{unixTimestamp}{milliseconds}";
        var metaBytes = Encoding.UTF8.GetBytes(metadata);

        using var sha = SHA512.Create();
        sha.TransformBlock(hashB64Bytes, 0, hashB64Bytes.Length, null, 0);
        sha.TransformFinalBlock(metaBytes, 0, metaBytes.Length);
        return Convert.ToBase64String(sha.Hash!);
    }

    /// <summary>
    /// Build the plaintext that gets fed into Twofish: "{sid} {username} {intermediate}".
    /// `intermediate` is the base64 string from SecondaryEncrypt — pure ASCII, no null bytes,
    /// so the C-string %s formatting works cleanly on the full 88 chars.
    /// </summary>
    public static byte[] BuildPlaintext(uint sessionId, string username, string intermediateB64)
    {
        var s = $"{sessionId} {username} {intermediateB64}";
        return Encoding.UTF8.GetBytes(s);
    }

    /// <summary>
    /// Twofish in OFB mode (output-feedback): keystream block 0 = E_K(IV); keystream block N+1
    /// = E_K(keystream block N); ciphertext = plaintext XOR keystream. The W101 binary's
    /// FUN_1425a7df0 implements exactly this loop. Block size = 16 bytes (Twofish standard).
    /// </summary>
    public static byte[] TwofishOfbEncrypt(byte[] key, byte[] iv16, byte[] plaintext)
    {
        if (key.Length != 16 && key.Length != 24 && key.Length != 32)
            throw new ArgumentException($"Twofish key must be 16/24/32 bytes; got {key.Length}");
        if (iv16.Length != 16)
            throw new ArgumentException($"IV must be 16 bytes; got {iv16.Length}");

        var engine = new TwofishEngine();
        engine.Init(forEncryption: true, new KeyParameter(key));

        var keystream = new byte[16];
        Array.Copy(iv16, keystream, 16);
        engine.ProcessBlock(keystream, 0, keystream, 0);   // first keystream = E_K(IV)

        var ciphertext = new byte[plaintext.Length];
        int pos = 0;
        for (int i = 0; i < plaintext.Length; i++)
        {
            if (pos == 16)
            {
                engine.ProcessBlock(keystream, 0, keystream, 0);   // OFB: encrypt previous keystream
                pos = 0;
            }
            ciphertext[i] = (byte)(plaintext[i] ^ keystream[pos++]);
        }
        return ciphertext;
    }

    /// <summary>
    /// Build the full Rec1 byte string given the user's credentials and the OFFER session
    /// parameters. Output is variable-length (typically ~102 bytes) and goes directly into
    /// the MSG_USER_AUTHEN_V3 "Rec1" STR field.
    /// </summary>
    public static byte[] BuildRec1(
        string username,
        string password,
        uint sessionId,
        uint unixTimestamp,
        uint operand,
        uint milliseconds)
    {
        var hashedPwB64  = HashPassword(password);                                              // base64 STR
        var intermediate = SecondaryEncrypt(hashedPwB64, sessionId, unixTimestamp, milliseconds); // base64 STR — uses MS not OP
        var plaintext    = BuildPlaintext(sessionId, username, intermediate);
        // EXPERIMENT: try MS for Twofish key derivation too (not just metadata).
        // 3-session --verify-rec1 success with "operand" param doesn't prove operand vs ms,
        // since we passed the SAME value as "op" that we'd now pass as "ms" — couldn't tell.
        var key1         = DeriveKey1(sessionId, unixTimestamp, milliseconds);                  // try MS
        var iv           = FixedKey2().AsSpan(0, 16).ToArray();                                 // first 16 bytes are the OFB IV
        return TwofishOfbEncrypt(key1, iv, plaintext);
    }

    /// <summary>
    /// Verification helper: skip our SHA-512 layers and accept a captured `intermediate` base64
    /// string directly. Used for diff-testing against the live binary's FUN_142517770 outputs.
    /// </summary>
    public static byte[] BuildRec1WithIntermediate(
        string username,
        string intermediateB64,
        uint sessionId,
        uint unixTimestamp,
        uint operand)
    {
        var plaintext = BuildPlaintext(sessionId, username, intermediateB64);
        var key1      = DeriveKey1(sessionId, unixTimestamp, operand);
        var iv        = FixedKey2().AsSpan(0, 16).ToArray();
        return TwofishOfbEncrypt(key1, iv, plaintext);
    }
}
