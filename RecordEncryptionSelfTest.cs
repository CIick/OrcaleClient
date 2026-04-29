using System.Security.Cryptography;
using System.Text;

namespace OrcaleClient;

public static class RecordEncryptionSelfTest
{
    public static int Run()
    {
        int passed = 0, failed = 0;

        // 1. SHA-512 of empty string — verifies built-in primitive
        {
            var got = Convert.ToHexString(SHA512.HashData(Array.Empty<byte>())).ToLowerInvariant();
            var expected = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
                           "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";
            Report("SHA-512 empty", got == expected, ref passed, ref failed);
        }

        // 2. Twofish-ECB known test vector (from official Twofish spec).
        //    Verifies BouncyCastle's TwofishEngine works as expected.
        {
            // Twofish 256-bit key, ECB encrypt of all-zero plaintext, 49 iterations
            // (https://www.schneier.com/wp-content/uploads/2016/02/ecb_ival.txt)
            // Single-shot: Key=0...0 (256-bit), PT=0...0 → CT = 57FF739D 4DC92C1B D7FC01700CC8216F
            var key = new byte[32];
            var pt = new byte[16];
            var ct = new byte[16];
            var engine = new Org.BouncyCastle.Crypto.Engines.TwofishEngine();
            engine.Init(forEncryption: true, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));
            engine.ProcessBlock(pt, 0, ct, 0);
            var got = Convert.ToHexString(ct);
            var expected = "57FF739D4DC92C1BD7FC01700CC8216F";
            Report("Twofish-256 ECB(0,0)", got == expected, ref passed, ref failed);
        }

        // 3. DeriveKey1 — verify byte splice positions (synthetic input, hand-checked offsets)
        {
            uint sid = 0x087E, ts = 0x69EEB54B, operand = 205;
            var key = RecordEncryption.DeriveKey1(sid, ts, operand);
            // Base sequence: 0x17, 0x18, 0x19, 0x1A, ..., 0x36
            // Then OVERWRITES at positions 4, 5, 6, 8, 9, 12, 13, 14, 15
            //   key[4]  = 0x7E (sid byte 0)
            //   key[5]  = 0x00 (sid byte 2)
            //   key[6]  = 0x08 (sid byte 1)
            //   key[7]  = 0x1E (unchanged base byte)
            //   key[8]  = 0x4B (ts byte 0)
            //   key[9]  = 0xEE (ts byte 2)
            //   key[10] = 0x21 (unchanged)
            //   key[11] = 0x22 (unchanged)
            //   key[12] = 0xB5 (ts byte 1)
            //   key[13] = 0x69 (ts byte 3)
            //   key[14] = 0xCD (operand byte 0)
            //   key[15] = 0x00 (operand byte 1)
            var expected = new byte[]
            {
                0x17, 0x18, 0x19, 0x1A, 0x7E, 0x00, 0x08, 0x1E,
                0x4B, 0xEE, 0x21, 0x22, 0xB5, 0x69, 0xCD, 0x00,
                0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E,
                0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
            };
            var match = key.SequenceEqual(expected);
            Report("DeriveKey1 byte splice", match, ref passed, ref failed);
            if (!match)
            {
                Console.WriteLine($"  expected: {Convert.ToHexString(expected)}");
                Console.WriteLine($"  got:      {Convert.ToHexString(key)}");
            }
        }

        // 4. FixedKey2 — verify descending sequence
        {
            var iv = RecordEncryption.FixedKey2();
            bool ok = iv.Length == 32;
            for (int i = 0; ok && i < 32; i++) ok = iv[i] == (byte)(0xB6 - i);
            Report("FixedKey2 descending 0xB6..0x97", ok, ref passed, ref failed);
        }

        // 5. HashPassword/SecondaryEncrypt return base64 strings
        {
            uint sid = 0x087E, ts = 0x69EEB54B, operand = 205;
            var hashB64 = RecordEncryption.HashPassword("hunter2");
            var inter   = RecordEncryption.SecondaryEncrypt(hashB64, sid, ts, operand);
            // Validate base64 + correct underlying byte length (64 bytes for SHA-512)
            bool ok1 = hashB64.Length == 88 && Convert.FromBase64String(hashB64).Length == 64;
            bool ok2 = inter.Length == 88 && Convert.FromBase64String(inter).Length == 64;
            Report("HashPassword returns 88-char base64 of 64 bytes", ok1, ref passed, ref failed);
            Report("SecondaryEncrypt returns 88-char base64 of 64 bytes", ok2, ref passed, ref failed);
            Console.WriteLine($"  hashedPw     base64: {hashB64}");
            Console.WriteLine($"  intermediate base64: {inter}");
        }

        // 6. End-to-end Rec1: just smoke-test that it produces non-empty output of plausible size
        {
            var rec1 = RecordEncryption.BuildRec1("testuser", "hunter2", 0x087E, 0x69EEB54B, 205, 0);
            bool ok = rec1.Length >= 50 && rec1.Length <= 200;
            Report($"BuildRec1 produces {rec1.Length}B output (50-200 expected)", ok, ref passed, ref failed);
            Console.WriteLine($"  Rec1 first 32: {Convert.ToHexString(rec1.AsSpan(0, Math.Min(32, rec1.Length)))}");
        }

        Console.WriteLine();
        Console.WriteLine($"{passed} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }

    private static void Report(string name, bool ok, ref int passed, ref int failed)
    {
        Console.WriteLine($"  {(ok ? "PASS" : "FAIL")}  {name}");
        if (ok) passed++; else failed++;
    }
}
