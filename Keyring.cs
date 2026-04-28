using System.Security.Cryptography;
using System.Text.Json;

namespace OrcaleClient;

public sealed record KeyringEntry(byte Operand, RSA PublicKey);

public sealed class Keyring
{
    private readonly Dictionary<byte, RSA> _byOperand;

    /// <summary>
    /// The original 1706-byte raw obfuscated keyring buffer (the `raw` field in
    /// keyring.json). FNV-1a slices of this buffer go into SESSION_ACCEPT's
    /// `key_hash` field. The server hashes the same slice on its side to verify.
    /// </summary>
    public byte[] RawBuf { get; }

    public IReadOnlyCollection<byte> Operands => _byOperand.Keys;

    private Keyring(Dictionary<byte, RSA> byOperand, byte[] rawBuf)
    {
        _byOperand = byOperand;
        RawBuf = rawBuf;
    }

    public bool TryGet(byte operand, out RSA key) => _byOperand.TryGetValue(operand, out key!);

    /// <summary>FNV-1a 32-bit hash. Standard prime/seed.</summary>
    public static uint Fnv1a(ReadOnlySpan<byte> data)
    {
        uint state = 0x811C9DC5u;
        for (int i = 0; i < data.Length; i++)
        {
            state ^= data[i];
            state *= 0x01000193u;
        }
        return state;
    }

    public static string ResolvePath(string? hint = null)
    {
        if (hint is not null && File.Exists(hint)) return hint;
        var binDir = AppContext.BaseDirectory;
        var candidates = new[]
        {
            hint,
            Path.Combine(binDir, "keyring.json"),
            Path.Combine(binDir, "..", "keys", "keyring.json"),
            Path.Combine(Environment.CurrentDirectory, "keyring.json"),
            "../keys/keyring.json",
        };
        foreach (var c in candidates)
        {
            if (c is not null && File.Exists(c)) return c;
        }
        throw new FileNotFoundException(
            "keyring.json not found. Place it next to the executable, or pass --keyring <path>.");
    }

    public static Keyring LoadFromJson(string? hint = null)
    {
        var path = ResolvePath(hint);
        using var doc = JsonDocument.Parse(File.ReadAllBytes(path));
        var root = doc.RootElement;
        var rawB64 = root.GetProperty("raw").GetString()
                     ?? throw new InvalidDataException("missing keyring 'raw' field");
        var rawBuf = Convert.FromBase64String(rawB64);

        var decoded = root.GetProperty("decoded");
        var dict = new Dictionary<byte, RSA>();
        foreach (var entry in decoded.EnumerateArray())
        {
            var operand = (byte)entry.GetProperty("operand").GetInt32();
            var pubB64 = entry.GetProperty("public").GetString()
                         ?? throw new InvalidDataException("missing public key");
            var der = Convert.FromBase64String(pubB64);
            var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(der, out _);
            dict[operand] = rsa;
        }
        return new Keyring(dict, rawBuf);
    }
}
