using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;
using OrcaleClient;

public static class ClientSigSelfTest
{
    public static int Run(string vectorsPath)
    {
        var json = File.ReadAllText(vectorsPath);
        var vectors = JsonSerializer.Deserialize<List<Vector>>(json,
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower })!;
        int pass = 0, fail = 0;
        foreach (var v in vectors)
        {
            var off = Convert.FromHexString(v.OffsetsHex);
            var code = Convert.FromHexString(v.CodeHex);
            var sig = new ClientSig(off, Array.Empty<byte>(), code);
            uint mask = (off.Length > 0 ? ClientSigChallenge.ControlIncludeOffsets : 0u);
            var msg = new byte[12];
            BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(0), mask);
            BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(4), v.Spec);
            BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(8), v.Key);
            uint hash = ClientSigChallenge.Compute(sig, msg);
            bool ok = hash == v.ExpectedHash;
            Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {v.Label,-18}  got=0x{hash:X8}  expected=0x{v.ExpectedHash:X8}");
            if (ok) pass++; else fail++;
        }
        Console.WriteLine($"\n{pass} passed, {fail} failed");
        return fail == 0 ? 0 : 1;
    }

    public class Vector
    {
        public string Label { get; set; } = "";
        public string OffsetsHex { get; set; } = "";
        public string CodeHex { get; set; } = "";
        public uint Key { get; set; }
        public uint Spec { get; set; }
        public uint ExpectedHash { get; set; }
    }
}
