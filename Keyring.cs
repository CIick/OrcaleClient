using System.Security.Cryptography;
using System.Text.Json;

namespace OrcaleClient;

public sealed record KeyringEntry(byte Operand, RSA PublicKey);

public sealed class Keyring
{
    private readonly Dictionary<byte, RSA> _byOperand;

    public IReadOnlyCollection<byte> Operands => _byOperand.Keys;

    private Keyring(Dictionary<byte, RSA> byOperand) => _byOperand = byOperand;

    public bool TryGet(byte operand, out RSA key) => _byOperand.TryGetValue(operand, out key!);

    /// <summary>
    /// Resolve the keyring path: try <paramref name="hint"/> first, then keyring.json
    /// next to the executing binary, then ../keys/keyring.json (dev-mode fallback).
    /// </summary>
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
        return new Keyring(dict);
    }
}
