namespace OrcaleClient;

public static class GcmDiffTest
{
    /// <summary>--gcm-diff KEY_HEX NONCE_HEX PLAINTEXT_HEX → encrypts with our impl + saves to file
    /// for comparison against PyCryptodome.</summary>
    public static int Run(string[] args)
    {
        if (args.Length < 4)
        {
            Console.Error.WriteLine("Usage: --gcm-diff KEY_HEX NONCE_HEX PLAINTEXT_HEX");
            return 2;
        }
        var key = Convert.FromHexString(args[1]);
        var nonce = Convert.FromHexString(args[2]);
        var pt = Convert.FromHexString(args[3]);

        using var ctx = StreamingAesGcm.Client(key, nonce);
        var ct = ctx.Encrypt(pt);
        Console.WriteLine($"plaintext  ({pt.Length}B): {Convert.ToHexString(pt.AsSpan(0, Math.Min(32, pt.Length)))}...");
        Console.WriteLine($"ciphertext ({ct.Length}B): {Convert.ToHexString(ct.AsSpan(0, Math.Min(32, ct.Length)))}...");
        Console.WriteLine($"ciphertext last 16:    {Convert.ToHexString(ct.AsSpan(Math.Max(0, ct.Length - 16)))}");
        File.WriteAllBytes("../wizproxy-keys/gcm_test_ct.bin", ct);
        return 0;
    }
}
