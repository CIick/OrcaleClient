using System.Buffers.Binary;

namespace OrcaleClient;

public sealed record Frame(bool IsControl, byte Opcode, byte[] Payload)
{
    public string Describe()
    {
        var hex = Convert.ToHexString(Payload);
        var kind = IsControl
            ? $"CONTROL opcode=0x{Opcode:X2} ({ControlName(Opcode)})"
            : Payload.Length >= 4
                ? $"DATA service={Payload[0]} order={Payload[1]} dml_len={BinaryPrimitives.ReadUInt16LittleEndian(Payload.AsSpan(2))}"
                : "DATA (truncated)";
        return $"Frame {kind} payload={Payload.Length}B\n  {hex}";
    }

    private static string ControlName(byte opcode) => opcode switch
    {
        0x00 => "SESSION_OFFER",
        0x03 => "KEEP_ALIVE",
        0x04 => "KEEP_ALIVE_RSP",
        0x05 => "SESSION_ACCEPT",
        _ => "?",
    };
}

public sealed class FrameReader(Stream stream)
{
    public async Task<Frame?> ReadAsync(CancellationToken ct = default)
    {
        var header = new byte[4];
        if (!await ReadExactAsync(header, ct)) return null;

        var magic = BinaryPrimitives.ReadUInt16LittleEndian(header);
        if (magic != 0xF00D) throw new InvalidDataException($"Bad magic 0x{magic:X4} (expected 0xF00D)");

        var first = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(2));
        int bodyLen;
        if (first == 0x8000)
        {
            var ext = new byte[4];
            if (!await ReadExactAsync(ext, ct)) return null;
            bodyLen = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(ext));
        }
        else
        {
            bodyLen = first;
        }

        var body = new byte[bodyLen];
        if (!await ReadExactAsync(body, ct)) return null;

        if (bodyLen < 4) throw new InvalidDataException($"Body too short ({bodyLen}B); need at least 4 for is_control+opcode+reserved");

        var isControl = body[0] != 0;
        var opcode = body[1];
        var payload = body[4..];
        return new Frame(isControl, opcode, payload);
    }

    private async Task<bool> ReadExactAsync(Memory<byte> dest, CancellationToken ct)
    {
        var read = 0;
        while (read < dest.Length)
        {
            var n = await stream.ReadAsync(dest[read..], ct);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }
}
