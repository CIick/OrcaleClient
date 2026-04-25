using System.Buffers.Binary;
using System.Security.Cryptography;

namespace OrcaleClient;

public readonly record struct OfferVerifyResult(
    bool Valid,
    byte Operand,
    int SignedMsgLen,
    string? MatchedScheme);

public sealed class OfferVerifier(Keyring keyring)
{
    /// <summary>
    /// Parse a SESSION_OFFER body (the 300-byte payload after the frame header)
    /// and try to verify the RSA signature against every plausible scheme
    /// (signature spec is undocumented). Returns the first scheme that passes,
    /// or Valid=false if none do.
    /// </summary>
    public OfferVerifyResult Verify(ReadOnlySpan<byte> body)
    {
        if (body.Length < 0x12B)
            throw new ArgumentException($"body too short ({body.Length}B); expected ≥ 0x12B");

        var signedMsgLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(body[0x0E..]);
        if (signedMsgLen < 256 + 1)
            return new OfferVerifyResult(false, 0, signedMsgLen, "signed_msg_len too small");

        var signedDataLen = signedMsgLen - 256;
        var signedDataStart = 0x12;
        var signedDataEnd = signedDataStart + signedDataLen;
        var signatureStart = signedDataEnd;
        var signatureEnd = signatureStart + 256;

        if (signatureEnd > body.Length)
            return new OfferVerifyResult(false, 0, signedMsgLen, "body too short for declared signed_msg_len");

        var operand = body[0x14];
        if (!keyring.TryGet(operand, out var rsa))
            return new OfferVerifyResult(false, operand, signedMsgLen, "operand not in keyring");

        var signature = body[signatureStart..signatureEnd].ToArray();

        // Try a matrix of (data range, hash algo, padding).
        // The signature MUST be over something — we know operand+exponent are in the bytes,
        // and an attacker can't forge them without one of the matching private keys.
        var candidateRanges = new (string label, byte[] data)[]
        {
            ("signed_data",        body[signedDataStart..signedDataEnd].ToArray()),
            ("header+signed_data", body[0..signedDataEnd].ToArray()),
            ("header(0..0x12)",    body[0..0x12].ToArray()),
        };
        var hashes = new[] { HashAlgorithmName.SHA1, HashAlgorithmName.SHA256, HashAlgorithmName.SHA512, HashAlgorithmName.MD5 };
        var paddings = new[] { RSASignaturePadding.Pkcs1, RSASignaturePadding.Pss };

        foreach (var (label, data) in candidateRanges)
        foreach (var hash in hashes)
        foreach (var padding in paddings)
        {
            try
            {
                if (rsa.VerifyData(data, signature, hash, padding))
                {
                    return new OfferVerifyResult(
                        Valid: true,
                        Operand: operand,
                        SignedMsgLen: signedMsgLen,
                        MatchedScheme: $"{padding}-{hash.Name} over {label}");
                }
            }
            catch (CryptographicException) { /* some combos throw on bad input — ignore */ }
        }

        return new OfferVerifyResult(false, operand, signedMsgLen, "no scheme matched");
    }
}
