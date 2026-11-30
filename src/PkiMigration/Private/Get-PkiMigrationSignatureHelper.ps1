<#
.SYNOPSIS
    Compiles (once) and returns the helper that verifies a certificate's signature against an issuer key.
.DESCRIPTION
    Pure managed code: the certificate's DER is split into its three parts (TBSCertificate,
    signatureAlgorithm, signatureValue) and the signature is verified with the issuer's RSA public key.
    No chain is built and no certificate store is read, so nothing is written to the operator's profile
    (an X509Chain would). RSA with PKCS#1 v1.5 only: any other key or signature algorithm answers null.
#>
function Get-PkiMigrationSignatureHelper {
    [CmdletBinding()]
    [OutputType([type])]
    param()

    $compileError = $null
    if (-not ('PkiMigration.Signature' -as [type])) {
        try {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace PkiMigration
{
    public static class Signature
    {
        // One DER element: where its content and the element itself end (single-byte tags, as in X.509).
        struct Tlv { public int ContentStart; public int ContentEnd; public int End; }

        static Tlv Read(byte[] b, int pos)
        {
            if (pos + 2 > b.Length) throw new FormatException("Truncated DER.");
            Tlv t = new Tlv();
            int first = b[pos + 1];
            if ((first & 0x80) == 0)
            {
                t.ContentStart = pos + 2;
                t.ContentEnd = t.ContentStart + first;
            }
            else
            {
                int n = first & 0x7F;
                if (n == 0 || n > 4) throw new FormatException("Unsupported DER length.");
                int len = 0;
                for (int i = 0; i < n; i++) len = (len << 8) | (b[pos + 2 + i] & 0xFF);
                t.ContentStart = pos + 2 + n;
                t.ContentEnd = t.ContentStart + len;
            }
            t.End = t.ContentEnd;
            if (t.End > b.Length) throw new FormatException("Truncated DER.");
            return t;
        }

        static string ReadOid(byte[] b, Tlv t)
        {
            StringBuilder sb = new StringBuilder();
            int firstArc = b[t.ContentStart] / 40;
            sb.Append(firstArc).Append('.').Append(b[t.ContentStart] - firstArc * 40);
            ulong value = 0;
            for (int i = t.ContentStart + 1; i < t.ContentEnd; i++)
            {
                value = (value << 7) | (uint)(b[i] & 0x7F);
                if ((b[i] & 0x80) == 0) { sb.Append('.').Append(value); value = 0; }
            }
            return sb.ToString();
        }

        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }
        public static bool? Verify(byte[] certificate, byte[] issuerCertificate)
        {
            try
            {
                Tlv cert = Read(certificate, 0);
                Tlv tbs = Read(certificate, cert.ContentStart);
                Tlv alg = Read(certificate, tbs.End);
                Tlv sig = Read(certificate, alg.End);
                string oid = ReadOid(certificate, Read(certificate, alg.ContentStart));
                HashAlgorithmName hash;
                switch (oid)
                {
                    case "1.2.840.113549.1.1.5": hash = HashAlgorithmName.SHA1; break;    // sha1WithRSAEncryption
                    case "1.2.840.113549.1.1.11": hash = HashAlgorithmName.SHA256; break;  // sha256WithRSAEncryption
                    case "1.2.840.113549.1.1.12": hash = HashAlgorithmName.SHA384; break;
                    case "1.2.840.113549.1.1.13": hash = HashAlgorithmName.SHA512; break;
                    default: return null;                                                // PSS, ECDSA, ...: not checked here
                }
                if (sig.ContentEnd - sig.ContentStart < 2) return null;
                byte[] value = new byte[sig.ContentEnd - sig.ContentStart - 1];
                Buffer.BlockCopy(certificate, sig.ContentStart + 1, value, 0, value.Length);  // past the "unused bits" octet
                byte[] toBeSigned = new byte[tbs.End - cert.ContentStart];
                Buffer.BlockCopy(certificate, cert.ContentStart, toBeSigned, 0, toBeSigned.Length);
                using (X509Certificate2 issuer = new X509Certificate2(issuerCertificate))
                using (RSA rsa = issuer.GetRSAPublicKey())
                {
                    if (rsa == null) return null;
                    return rsa.VerifyData(toBeSigned, value, hash, RSASignaturePadding.Pkcs1);
                }
            }
            catch { return null; }
        }
    }
}
'@
        } catch { $compileError = $_.Exception.Message }
    }
    if (-not ('PkiMigration.Signature' -as [type])) {
        throw "Could not compile the PkiMigration.Signature helper (Add-Type failed): $compileError"
    }
    [PkiMigration.Signature]
}
