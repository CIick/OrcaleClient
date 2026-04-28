using System.Security.Cryptography;
using System.Text;

namespace OrcaleClient;

internal static class SelfTest
{
    public static int RunAesRoundTrip()
    {
        var key = RandomNumberGenerator.GetBytes(16);
        var iv = RandomNumberGenerator.GetBytes(16);
        var plaintext = Encoding.UTF8.GetBytes("hello orcale — round trip test");

        Console.WriteLine($"AES-GCM round trip self-test");
        Console.WriteLine($"  key = {Convert.ToHexString(key)}");
        Console.WriteLine($"  iv  = {Convert.ToHexString(iv)}");
        Console.WriteLine($"  plaintext ({plaintext.Length} B): {Encoding.UTF8.GetString(plaintext)}");

        // Sender pipe
        using var send = new AesGcmSession(key, iv, SessionDirection.ClientToServer, new Last12XorStrategy());
        var ciphertext = send.Encrypt(plaintext);
        Console.WriteLine($"  ciphertext+tag ({ciphertext.Length} B): {Convert.ToHexString(ciphertext)}");

        // Receiver pipe (server's view of the same direction)
        using var recv = new AesGcmSession(key, iv, SessionDirection.ClientToServer, new Last12XorStrategy());
        var decoded = recv.Decrypt(ciphertext);
        var decodedStr = Encoding.UTF8.GetString(decoded);
        Console.WriteLine($"  decrypted ({decoded.Length} B): {decodedStr}");

        if (!decoded.AsSpan().SequenceEqual(plaintext))
        {
            Console.WriteLine("FAIL: round trip mismatch");
            return 1;
        }

        // Send a second message — counter should advance, both sides stay in sync
        var ct2 = send.Encrypt(Encoding.UTF8.GetBytes("second message"));
        var pt2 = Encoding.UTF8.GetString(recv.Decrypt(ct2));
        Console.WriteLine($"  second msg roundtrip: \"{pt2}\"");

        Console.WriteLine("PASS — .NET AesGcm wiring works; nonce strategy round-trips against itself.");
        Console.WriteLine("(NOTE: only proves OUR encrypt and decrypt agree. Whether KI's server agrees");
        Console.WriteLine(" with HypothesisLast12Strategy needs a live probe — that's step 5.)");
        return 0;
    }
}
