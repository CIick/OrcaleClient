using System.Buffers.Binary;
using System.Text;

namespace OrcaleClient;

/// <summary>
/// Builder for the W101 MSG_USER_AUTHEN_V3 inner frame (svc=7, msg=27).
///
/// Wire format (verified by decoding capture6.pcapng's first encrypted client→server frame):
///   inner[0..4]   = 0x01, 0x00, 0x00, 0x00      // is_control=0, opcode=0 (DATA), reserved
/// Wait — for DML messages, is_control=0 (NOT 1). Let me re-check from capture6:
///   capture6 inner[0..4] = 00 00 00 00          // is_control=0, opcode=0 (DML), reserved=0,0
///   inner[4..8]   = svc(=7), msg(=27), len_lo, len_hi   // u16 LE declared_len = 636
///   inner[8..]    = field data
///
/// For svc=7, the wire format has fields starting directly at DML[4] (so at inner[8]).
/// The trailing byte after the message is a null terminator (declared_len + 1 = actual_len).
///
/// Field layout (per LoginMessages.xml, _MsgOrder=27):
///   Rec1            STR    (encrypted credential blob)
///   Version         STR    e.g. "W.1.600.1"
///   Revision        STR    e.g. "r796858.Wizard_1_600"
///   DataRevision    STR    same as Revision
///   CRC             STR    "1=...,2=...,..." game-file CRC list
///   MachineID       GID    u64
///   Locale          STR    e.g. "en-US"
///   PatchClientID   STR    "{guid}:{guid}"
///   IsSteamPatcher  UINT   0/1
///   ConsoleType     UBYT
///   PlatformChatID  STR
///   SteamID         STR
///   SteamAuthTicket STR
/// </summary>
public static class MsgUserAuthenV3
{
    public const byte ServiceId = 7;
    public const byte MessageId = 27;
    public const bool IsControl = false;
    public const byte Opcode = 0;        // DATA opcode (DML)

    public static byte[] Build(
        byte[] rec1,
        string version,
        string revision,
        string dataRevision,
        string crc,
        ulong machineId,
        string locale,
        string patchClientId,
        uint isSteamPatcher,
        byte consoleType,
        string platformChatId,
        string steamId,
        string steamAuthTicket)
    {
        // Pack the field data first (everything after DML[4..])
        var body = new MemoryStream();
        WriteStr(body, rec1);
        WriteStr(body, version);
        WriteStr(body, revision);
        WriteStr(body, dataRevision);
        WriteStr(body, crc);
        WriteU64Le(body, machineId);
        WriteStr(body, locale);
        WriteStr(body, patchClientId);
        WriteU32Le(body, isSteamPatcher);
        body.WriteByte(consoleType);
        WriteStr(body, platformChatId);
        WriteStr(body, steamId);
        WriteStr(body, steamAuthTicket);
        var bodyBytes = body.ToArray();

        // DML message: svc(1) + msg(1) + declared_len_u16(2) + body + trailing_null(1)
        // declared_len = total bytes of (svc + msg + len + body) — i.e., 4 + body.Length
        ushort declaredLen = checked((ushort)(4 + bodyBytes.Length));
        var dml = new byte[5 + bodyBytes.Length];   // +1 for trailing null
        dml[0] = ServiceId;
        dml[1] = MessageId;
        BinaryPrimitives.WriteUInt16LittleEndian(dml.AsSpan(2), declaredLen);
        bodyBytes.CopyTo(dml.AsSpan(4));
        // dml[4 + bodyBytes.Length] = 0 (already zero-init)

        // Inner frame: 4-byte header + DML
        var inner = new byte[4 + dml.Length];
        inner[0] = (byte)(IsControl ? 1 : 0);
        inner[1] = Opcode;
        // inner[2..4] = reserved 0
        dml.CopyTo(inner.AsSpan(4));
        return inner;
    }

    private static void WriteStr(Stream s, string value)
    {
        WriteStr(s, Encoding.UTF8.GetBytes(value));
    }

    private static void WriteStr(Stream s, byte[] bytes)
    {
        Span<byte> len = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(len, checked((ushort)bytes.Length));
        s.Write(len);
        s.Write(bytes);
    }

    private static void WriteU32Le(Stream s, uint v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, v);
        s.Write(b);
    }

    private static void WriteU64Le(Stream s, ulong v)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(b, v);
        s.Write(b);
    }
}
