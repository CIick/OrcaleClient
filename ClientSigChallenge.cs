using System.Buffers.Binary;

namespace OrcaleClient;

/// <summary>
/// W101 ClientSig challenge processor — port of wizproxy's
/// session/challenges/client_sig.py. Verified byte-for-byte against
/// wizproxy's Python implementation on random test vectors.
///
/// Inputs come from the SESSION_OFFER's 12-byte challenge_buf:
///   bytes  0..3  control_mask (u32 LE)
///   bytes  4..7  spec         (u32 LE)
///   bytes  8..11 key          (u32 LE)
///
/// The algorithm:
///   1. Concatenate scramble(offsets, key) [if INCLUDE_OFFSETS]
///                || scramble(modules, key) [if INCLUDE_MODULES]
///                || scramble(code, key)    [always]
///   2. If OBFUSCATE bit, XOR each byte with control_mask bytes (cycled)
///   3. Apply chosen hash variant (`spec & 3`) over the buffer with
///      `chunk_size` interleave and `rounds` repetitions, using `seed`.
/// </summary>
public sealed class ClientSig
{
    public byte[] Offsets { get; }
    public byte[] Modules { get; }
    public byte[] Code    { get; }

    public ClientSig(byte[] offsets, byte[] modules, byte[] code)
    {
        Offsets = offsets;
        Modules = modules;
        Code    = code;
    }

    /// <summary>
    /// Load the wizproxy ClientSig.dec.bin format:
    ///   [u32 offsets_len] [offsets] [u32 modules_len] [modules] [u32 code_len] [code]
    /// </summary>
    public static ClientSig FromDecBin(byte[] data)
    {
        int oL = (int)BinaryPrimitives.ReadUInt32LittleEndian(data);
        var off = data[4..(4 + oL)];
        int ms = 4 + oL;
        int mL = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(ms));
        var mod = data[(ms + 4)..(ms + 4 + mL)];
        int cs = ms + 4 + mL;
        int cL = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(cs));
        var code = data[(cs + 4)..(cs + 4 + cL)];
        return new ClientSig(off, mod, code);
    }

    public static string ResolvePath(string? hint = null)
    {
        if (hint is not null && File.Exists(hint)) return hint;
        var binDir = AppContext.BaseDirectory;
        var candidates = new[]
        {
            hint,
            Path.Combine(binDir, "ClientSig.dec.bin"),
            Path.Combine(binDir, "..", "wizproxy-keys", "ClientSig.dec.bin"),
            Path.Combine(Environment.CurrentDirectory, "ClientSig.dec.bin"),
            "../wizproxy-keys/ClientSig.dec.bin",
        };
        foreach (var c in candidates)
            if (c is not null && File.Exists(c)) return c;
        throw new FileNotFoundException(
            "ClientSig.dec.bin not found. Place it next to the executable, or pass --client-sig <path>.");
    }

    public static ClientSig LoadFromFile(string? hint = null)
        => FromDecBin(ReadDecBinBytes(hint));

    /// <summary>Read ClientSig.dec.bin from disk if found, else from the embedded resource.
    /// Disk takes precedence so --client-sig overrides still work for dev/testing.</summary>
    private static byte[] ReadDecBinBytes(string? hint)
    {
        if (hint is not null && File.Exists(hint))
            return File.ReadAllBytes(hint);
        try
        {
            var p = ResolvePath(hint);
            return File.ReadAllBytes(p);
        }
        catch (FileNotFoundException)
        {
            using var s = typeof(ClientSig).Assembly.GetManifestResourceStream("OrcaleClient.Embedded.ClientSig.dec.bin")
                ?? throw new FileNotFoundException("ClientSig.dec.bin not found on disk and not embedded.");
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            return ms.ToArray();
        }
    }
}

public static class ClientSigChallenge
{
    public const byte ChallengeId = 0xF1;

    public const uint ControlDisable        = 1u << 5;
    public const uint ControlIncludeOffsets = 1u << 9;
    public const uint ControlIncludeModules = 1u << 12;
    public const uint ControlObfuscate      = 1u << 17;

    /// <summary>Scramble a buffer in the W101 way: per-byte XOR with cycling
    /// 4-byte key, with periodic byte-repeat insertions controlled by `step`
    /// (a 5-bit value extracted from specific bits of `key`).</summary>
    public static byte[] Scramble(ReadOnlySpan<byte> data, uint key)
    {
        var kb = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(kb, key);
        int step =
              (int)((key >>  3) & 1)
            | (int)((key >>  4) & 2)
            | (int)((key >>  5) & 4)
            | (int)((key >> 11) & 8)
            | (int)((key >> 14) & 16);

        var outBuf = new List<byte>(data.Length + (step != 0 ? data.Length / step : 0));
        for (int i = 0; i < data.Length; i++)
        {
            byte b = data[i];
            if (step != 0 && outBuf.Count != 0 && outBuf.Count % step == 0)
                outBuf.Add(outBuf[^1]);
            outBuf.Add((byte)(kb[outBuf.Count & 3] ^ b));
        }
        return outBuf.ToArray();
    }

    public static uint Fnv1aRound(uint acc, byte b) => unchecked((acc ^ b) * 0x01000193u);
    public static uint FnvRound(uint acc, byte b)   => unchecked((acc * 0x01000193u) ^ b);
    public static uint JenkinsRound(uint acc, byte b)
    {
        unchecked
        {
            acc = acc + b;
            acc = acc + (acc << 10);
            return acc ^ (acc >> 6);
        }
    }
    public static uint PjwRound(uint acc, byte b)
    {
        unchecked
        {
            acc = (acc << 4) + b;
            uint high = acc & 0xF0000000u;
            if (high != 0) acc ^= high >> 24;
            return acc & ~high;
        }
    }

    private static Func<uint, byte, uint> ProcessingFunc(uint spec) =>
        (spec & 3) switch
        {
            0 => Fnv1aRound,
            1 => FnvRound,
            2 => JenkinsRound,
            _ => PjwRound,
        };

    private static int ChunkSize(uint spec) => (int)((spec & 0x3C) >> 2) + 1;
    private static int Rounds(uint spec)    => (int)((spec & 0xC0) >> 6) + 1;
    private static uint Seed(uint spec)     => spec >> 8;

    /// <summary>Verbose variant that prints intermediate buffer state to Console for diagnosis.</summary>
    public static uint ComputeVerbose(ClientSig sig, ReadOnlySpan<byte> message)
    {
        if (message.Length < 12) throw new ArgumentException();
        uint controlMask = BinaryPrimitives.ReadUInt32LittleEndian(message);
        uint spec        = BinaryPrimitives.ReadUInt32LittleEndian(message[4..]);
        uint key         = BinaryPrimitives.ReadUInt32LittleEndian(message[8..]);
        Console.WriteLine($"control_mask=0x{controlMask:X8} spec=0x{spec:X8} key=0x{key:X8}");
        Console.WriteLine($"  flags: DISABLE={(controlMask>>5)&1} OFFSETS={(controlMask>>9)&1} MODULES={(controlMask>>12)&1} OBFUSCATE={(controlMask>>17)&1}");
        Console.WriteLine($"  spec: algo={spec & 3} chunk={ChunkSize(spec)} rounds={Rounds(spec)} seed=0x{Seed(spec):X}");
        if ((controlMask & ControlDisable) != 0) { Console.WriteLine("DISABLED -> 0"); return 0; }

        var buf = new List<byte>();
        if ((controlMask & ControlIncludeOffsets) != 0) buf.AddRange(Scramble(sig.Offsets, key));
        if ((controlMask & ControlIncludeModules) != 0) buf.AddRange(Scramble(sig.Modules, key));
        buf.AddRange(Scramble(sig.Code, key));
        Console.WriteLine($"buffer pre-obfuscate: len={buf.Count}");
        Console.WriteLine($"  first16: {Convert.ToHexString(buf.Take(16).ToArray()).ToLowerInvariant()}");
        Console.WriteLine($"  last16:  {Convert.ToHexString(buf.Skip(buf.Count - 16).ToArray()).ToLowerInvariant()}");

        if ((controlMask & ControlObfuscate) != 0)
        {
            var cb = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(cb, controlMask);
            Console.WriteLine($"  cb (LE bytes of mask): {Convert.ToHexString(cb).ToLowerInvariant()}");
            for (int i = 0; i < buf.Count; i++) buf[i] ^= cb[i & 3];
            Console.WriteLine($"buffer post-obfuscate: first16: {Convert.ToHexString(buf.Take(16).ToArray()).ToLowerInvariant()}");
            Console.WriteLine($"buffer post-obfuscate: last16:  {Convert.ToHexString(buf.Skip(buf.Count - 16).ToArray()).ToLowerInvariant()}");
        }

        var func   = ProcessingFunc(spec);
        int chunk  = ChunkSize(spec);
        int rds    = Rounds(spec);
        uint state = Seed(spec);
        for (int r = 0; r < rds; r++)
        {
            for (int i = 0; i < chunk; i++)
                for (int b = i; b < buf.Count; b += chunk)
                    state = func(state, buf[b]);
            Console.WriteLine($"after round {r}: 0x{state:X8}");
        }
        return state;
    }

    /// <summary>
    /// Compute the 32-bit challenge_answer for the given (sig, message).
    /// `message` is the 12-byte challenge_buf (control_mask, spec, key).
    /// Returns 0 if CONTROL_DISABLE is set.
    /// </summary>
    public static uint Compute(ClientSig sig, ReadOnlySpan<byte> message)
    {
        if (message.Length < 12)
            throw new ArgumentException("challenge_buf < 12 bytes", nameof(message));

        uint controlMask = BinaryPrimitives.ReadUInt32LittleEndian(message);
        uint spec        = BinaryPrimitives.ReadUInt32LittleEndian(message[4..]);
        uint key         = BinaryPrimitives.ReadUInt32LittleEndian(message[8..]);

        if ((controlMask & ControlDisable) != 0) return 0;

        var buf = new List<byte>();
        if ((controlMask & ControlIncludeOffsets) != 0) buf.AddRange(Scramble(sig.Offsets, key));
        if ((controlMask & ControlIncludeModules) != 0) buf.AddRange(Scramble(sig.Modules, key));
        buf.AddRange(Scramble(sig.Code, key));

        if ((controlMask & ControlObfuscate) != 0)
        {
            var cb = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(cb, controlMask);
            for (int i = 0; i < buf.Count; i++) buf[i] ^= cb[i & 3];
        }

        var func   = ProcessingFunc(spec);
        int chunk  = ChunkSize(spec);
        int rounds = Rounds(spec);
        uint state = Seed(spec);

        for (int r = 0; r < rounds; r++)
            for (int i = 0; i < chunk; i++)
                for (int b = i; b < buf.Count; b += chunk)
                    state = func(state, buf[b]);

        return state;
    }
}
