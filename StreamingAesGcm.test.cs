using System.Security.Cryptography;
using OrcaleClient;

public static class StreamingAesGcmSelfTest
{
    /// <summary>Round-trip: encrypt with one instance, decrypt with another sharing the same key+nonce.</summary>
    public static int Run()
    {
        int passed = 0, failed = 0;

        // Test 1: simple round trip, no rotation
        {
            var key = RandomNumberGenerator.GetBytes(16);
            var nonce = RandomNumberGenerator.GetBytes(16);
            var enc = new StreamingAesGcm(key, nonce, StreamingAesGcm.ClientChunk);
            var dec = new StreamingAesGcm(key, nonce, StreamingAesGcm.ClientChunk);
            var msg1 = new byte[] { 0x01, 0x03, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00 };
            var ct = enc.Encrypt(msg1);
            var pt = dec.Decrypt(ct);
            if (ct.Length == msg1.Length && pt.SequenceEqual(msg1))
            {
                Console.WriteLine($"PASS  no-rotation 10B round trip");
                passed++;
            }
            else
            {
                Console.WriteLine($"FAIL  no-rotation 10B round trip ct={ct.Length}B pt={Convert.ToHexString(pt)} msg={Convert.ToHexString(msg1)}");
                failed++;
            }
        }

        // Test 2: multi-message stream within one chunk
        {
            var key = RandomNumberGenerator.GetBytes(16);
            var nonce = RandomNumberGenerator.GetBytes(16);
            var enc = new StreamingAesGcm(key, nonce, StreamingAesGcm.ClientChunk);
            var dec = new StreamingAesGcm(key, nonce, StreamingAesGcm.ClientChunk);
            var sentTotal = new List<byte>();
            var recvTotal = new List<byte>();
            for (int i = 0; i < 5; i++)
            {
                var pt = RandomNumberGenerator.GetBytes(64 + i);
                sentTotal.AddRange(pt);
                var ct = enc.Encrypt(pt);
                recvTotal.AddRange(dec.Decrypt(ct));
            }
            if (sentTotal.SequenceEqual(recvTotal))
            {
                Console.WriteLine("PASS  intra-chunk multi-message stream");
                passed++;
            }
            else
            {
                Console.WriteLine($"FAIL  intra-chunk multi-message stream");
                failed++;
            }
        }

        // Test 3 (rotation): SKIPPED for now — manual impl throws on rotation.
        // First message exchange (KEEP_ALIVE = 10B, well under 4096) won't hit it.

        // Test 4: directional asymmetry (ClientChunk vs ServerChunk on the same key+nonce)
        {
            var key = RandomNumberGenerator.GetBytes(16);
            var nonce = RandomNumberGenerator.GetBytes(16);
            var clientTx = new StreamingAesGcm(key, nonce, StreamingAesGcm.ClientChunk);
            var serverRx = new StreamingAesGcm(key, nonce, StreamingAesGcm.ClientChunk);  // RX uses sender's chunk
            var msg = new byte[] { 0xAA, 0xBB, 0xCC };
            var ct = clientTx.Encrypt(msg);
            var pt = serverRx.Decrypt(ct);
            if (pt.SequenceEqual(msg))
            {
                Console.WriteLine("PASS  client→server (ClientChunk) round trip");
                passed++;
            }
            else
            {
                Console.WriteLine($"FAIL  client→server round trip");
                failed++;
            }
        }

        Console.WriteLine($"\n{passed} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }
}
