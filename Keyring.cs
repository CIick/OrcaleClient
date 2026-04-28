using System.Security.Cryptography;
using System.Text.Json;

namespace OrcaleClient;

public sealed record KeyringEntry(byte Operand, RSA PublicKey);

public sealed class Keyring
{
    private readonly Dictionary<byte, RSA> _byOperand;

    /// <summary>
    /// The 1706-byte keyring buffer that gets FNV-1a'd for SESSION_ACCEPT's `key_hash`.
    /// IMPORTANT: This is NOT the OBFUSCATED static `raw` from keyring.json — that's
    /// the on-disk PE form. At runtime the binary transforms it (the .data section
    /// containing this buffer is overwritten during init). To get the right key_hash,
    /// we must hash the RUNTIME bytes, which can be captured once via Cheat Engine
    /// from RVA 0x3272000 of WizardGraphicalClient.exe and saved to runtime_keyring.bin.
    /// If runtime_keyring.bin is found alongside keyring.json, RawBuf uses it; otherwise
    /// falls back to the static `raw` (which produces wrong hashes — only useful for
    /// wizproxy MITM scenarios where both client and server use the same static form).
    /// </summary>
    public byte[] RawBuf { get; }

    /// <summary>True if RawBuf is the runtime-captured (correct) buffer; false if static (wrong).</summary>
    public bool IsRuntimeBuf { get; }

    public IReadOnlyCollection<byte> Operands => _byOperand.Keys;

    private Keyring(Dictionary<byte, RSA> byOperand, byte[] rawBuf, bool isRuntimeBuf)
    {
        _byOperand = byOperand;
        RawBuf = rawBuf;
        IsRuntimeBuf = isRuntimeBuf;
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

    public static Keyring LoadFromJson(string? hint = null, string? runtimeKeyringPath = null)
    {
        var path = ResolvePath(hint);
        using var doc = JsonDocument.Parse(File.ReadAllBytes(path));
        var root = doc.RootElement;
        var rawB64 = root.GetProperty("raw").GetString()
                     ?? throw new InvalidDataException("missing keyring 'raw' field");
        var staticBuf = Convert.FromBase64String(rawB64);

        // Prefer runtime_keyring.bin if present alongside keyring.json (or via hint).
        var rtPath = ResolveRuntimeKeyring(runtimeKeyringPath, path);
        byte[] rawBuf;
        bool isRuntime;
        if (rtPath is not null)
        {
            rawBuf = File.ReadAllBytes(rtPath);
            isRuntime = true;
            if (rawBuf.Length != staticBuf.Length)
                throw new InvalidDataException(
                    $"runtime_keyring.bin length {rawBuf.Length} does not match static keyring length {staticBuf.Length}");
        }
        else
        {
            rawBuf = staticBuf;
            isRuntime = false;
        }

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
        return new Keyring(dict, rawBuf, isRuntime);
    }

    private static string? ResolveRuntimeKeyring(string? hint, string keyringJsonPath)
    {
        if (hint is not null && File.Exists(hint)) return hint;
        var binDir = AppContext.BaseDirectory;
        var candidates = new[]
        {
            hint,
            Path.Combine(binDir, "runtime_keyring.bin"),
            Path.Combine(Path.GetDirectoryName(keyringJsonPath) ?? ".", "runtime_keyring.bin"),
            Path.Combine(binDir, "..", "wizproxy-keys", "runtime_keyring.bin"),
            Path.Combine(Environment.CurrentDirectory, "runtime_keyring.bin"),
            "../wizproxy-keys/runtime_keyring.bin",
        };
        foreach (var c in candidates)
            if (c is not null && File.Exists(c)) return c;
        return null;
    }
}
