namespace OrcaleClient;

/// <summary>
/// Diagnostic tool: decrypt a captured Rec1 with our derived (Key1, IV) to recover the
/// plaintext that the binary fed into Twofish-OFB. Then we can compare to what we'd format
/// and find the difference.
/// </summary>
public static class DecryptRec1Test
{
    public static int Run(string[] args)
    {
        // --decrypt-rec1 SID_HEX TS_HEX OPERAND_HEX REC1_HEX
        if (args.Length < 5)
        {
            Console.Error.WriteLine("Usage: --decrypt-rec1 SID_HEX TS_HEX OPERAND_HEX REC1_HEX");
            return 2;
        }
        uint sid     = uint.Parse(args[1].StartsWith("0x") ? args[1][2..] : args[1], System.Globalization.NumberStyles.HexNumber);
        uint ts      = uint.Parse(args[2].StartsWith("0x") ? args[2][2..] : args[2], System.Globalization.NumberStyles.HexNumber);
        uint operand = uint.Parse(args[3].StartsWith("0x") ? args[3][2..] : args[3], System.Globalization.NumberStyles.HexNumber);
        var rec1 = Convert.FromHexString(args[4]);

        var key = RecordEncryption.DeriveKey1(sid, ts, operand);
        var iv  = RecordEncryption.FixedKey2().AsSpan(0, 16).ToArray();

        // OFB decrypt = same as encrypt
        var pt = RecordEncryption.TwofishOfbEncrypt(key, iv, rec1);
        Console.WriteLine($"Key1:        {Convert.ToHexString(key)}");
        Console.WriteLine($"IV:          {Convert.ToHexString(iv)}");
        Console.WriteLine($"Recovered plaintext ({pt.Length}B):");
        Console.WriteLine($"  hex:   {Convert.ToHexString(pt)}");
        try
        {
            var asAscii = System.Text.Encoding.UTF8.GetString(pt);
            Console.WriteLine($"  ascii: {asAscii}");
        }
        catch (Exception e) { Console.WriteLine($"  ascii decode failed: {e.Message}"); }
        return 0;
    }
}
