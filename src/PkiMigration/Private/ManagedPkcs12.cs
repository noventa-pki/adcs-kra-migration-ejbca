// PKCS#12 (RFC 7292) reader and writer, CAPI PRIVATEKEYBLOB converter and arithmetic RSA key proof,
// in managed code. A private key is only ever a byte array here (RsaPrivateKey): nothing in this file
// creates a CAPI or CNG key object, so no key container - and no key-container file in the operator's
// profile - can come into existence for a key that passes through the module.
// A keystore is read as DER or as BER (indefinite lengths, segmented OCTET STRINGs: how BouncyCastle stores
// one, and what some EJBCA versions answer a recovery with); the module's own keystores are written as DER.
// Compiled once per process by Get-PkiMigrationPkcs12.ps1 (Add-Type), with System.Numerics.
// C# 5 only: Windows PowerShell 5.1 compiles Add-Type sources with the C# 5 compiler.
using System;
using System.Collections.Generic;
using System.IO;
using System.Numerics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace PkiMigration.ManagedPkcs12
{
    public sealed class CertificateEntry
    {
        public byte[] Der;
        public string FriendlyName;
        public byte[] LocalKeyId;
    }

    public sealed class RsaKeyEntry
    {
        public byte[] Pkcs8;          // PKCS#8 PrivateKeyInfo, DER (the array RsaPrivateKey holds)
        public string FriendlyName;
        public byte[] LocalKeyId;
        public BigInteger N, E, D, P, Q, DP, DQ, InverseQ;

        /// <summary>Zeroes the eight numbers of the key where they are kept.</summary>
        public void WipeNumbers()
        {
            Pkcs12.Wipe(ref N); Pkcs12.Wipe(ref E); Pkcs12.Wipe(ref D); Pkcs12.Wipe(ref P);
            Pkcs12.Wipe(ref Q); Pkcs12.Wipe(ref DP); Pkcs12.Wipe(ref DQ); Pkcs12.Wipe(ref InverseQ);
        }
    }

    /// <summary>An RSA private key held as bytes (PKCS#8 PrivateKeyInfo, DER). The bytes are not a
    /// property - PowerShell would print them: ToPkcs8() hands out a copy, Clear() zeroes them, and
    /// ToString() says only what the key is.</summary>
    public sealed class RsaPrivateKey
    {
        private byte[] bytes;
        internal RsaKeyEntry Entry;

        internal RsaPrivateKey(RsaKeyEntry entry, byte[] pkcs8) { Entry = entry; bytes = pkcs8; }

        public string Algorithm { get { return "RSA"; } }
        public int Bits { get { return Entry == null ? 0 : BitLength(Entry.N); } }
        public bool IsCleared { get { return bytes == null; } }

        /// <summary>A copy of the PKCS#8 encoding. The caller owns that copy and should clear it.</summary>
        public byte[] ToPkcs8()
        {
            if (bytes == null) throw new InvalidOperationException("The private key was cleared.");
            return Der.Bytes(bytes, 0, bytes.Length);
        }

        /// <summary>The encoding itself, for the methods of this class: no copy, never handed out.</summary>
        internal byte[] Internal { get { return bytes; } }

        /// <summary>Zeroes the key: its bytes, and the eight numbers it was parsed into. Nothing can be
        /// done with it afterwards.</summary>
        public void Clear()
        {
            if (bytes != null) { Array.Clear(bytes, 0, bytes.Length); bytes = null; }
            if (Entry != null) Entry.WipeNumbers();
            Entry = null;
        }

        public override string ToString()
        {
            return IsCleared ? "RSA private key (cleared)" : "RSA private key (" + Bits + " bits)";
        }

        static int BitLength(BigInteger v)
        {
            // BigInteger.ToByteArray(): little-endian magnitude plus a sign byte (0 for a positive value)
            byte[] le = v.ToByteArray();
            int bits = (le.Length - 2) * 8, top = le[le.Length - 2] & 0xFF;
            while (top != 0) { bits++; top >>= 1; }
            return bits;
        }
    }

    public sealed class Pkcs12Content
    {
        public List<CertificateEntry> Certificates = new List<CertificateEntry>();
        public List<RsaPrivateKey> Keys = new List<RsaPrivateKey>();
        public List<string> Schemes = new List<string>();   // what was decrypted, and how
        public bool MacVerified;                            // false when the file has no MAC
        public bool HasMac;

        /// <summary>Zeroes every private key this content holds.</summary>
        public void Clear()
        {
            foreach (RsaPrivateKey k in Keys) k.Clear();
        }
    }

    internal struct Tlv
    {
        public int Tag;      // -1 = absent
        public int At;       // the tag octet itself
        public int Start;    // first content octet
        public int End;      // one past the last content octet
        public int Next;     // one past the last encoding octet

        public static Tlv None { get { Tlv t = new Tlv(); t.Tag = -1; return t; } }
    }

    internal static class Der
    {
        // The end of an indefinite-length encoding, and the octets of a segmented OCTET STRING, are found by
        // walking their elements recursively. Nesting them deeper than this is refused instead of risking the
        // stack; a keystore has a handful of levels.
        internal const int MaxNesting = 32;

        public static Tlv Read(byte[] b, int p, int limit) { return Read(b, p, limit, 0); }

        static Tlv Read(byte[] b, int p, int limit, int nesting)
        {
            Tlv t = new Tlv();
            t.Tag = -1;
            if (p >= limit) throw new FormatException("DER: unexpected end of data");
            int tag = b[p] & 0xFF;
            if ((tag & 0x1F) == 0x1F) throw new FormatException("DER: multi-byte tags are not supported");
            int q = p + 1;
            if (q >= limit) throw new FormatException("DER: truncated length");
            int len = b[q++] & 0xFF;
            if ((len & 0x80) != 0)
            {
                int k = len & 0x7F;
                if (k == 0)
                {
                    // BER, which PKCS#12 is defined with: no length, the constructed content ends at 00 00.
                    // BouncyCastle stores a keystore this way; the DER writers give the length.
                    if ((tag & 0x20) == 0) throw new FormatException("ASN.1: a primitive encoding cannot have an indefinite length");
                    if (nesting >= MaxNesting) throw new FormatException("ASN.1: indefinite lengths are nested too deeply");
                    q = EndOfContents(b, q, limit, nesting);
                    t.Tag = tag;
                    t.At = p;
                    t.Start = p + 2;
                    t.End = q;
                    t.Next = q + 2;
                    return t;
                }
                if (k > 4 || q + k > limit)
                    throw new FormatException("DER: oversized or truncated length");
                len = 0;
                for (int i = 0; i < k; i++) len = (len << 8) | (b[q++] & 0xFF);
            }
            t.Tag = tag;
            t.At = p;
            t.Start = q;
            t.End = q + len;
            t.Next = t.End;
            if (t.End > limit) throw new FormatException("DER: length beyond data");
            return t;
        }

        // Where the end-of-contents octets of an indefinite-length encoding begin
        static int EndOfContents(byte[] b, int p, int limit, int nesting)
        {
            while (!(p + 2 <= limit && b[p] == 0x00 && b[p + 1] == 0x00)) p = Read(b, p, limit, nesting + 1).Next;
            return p;
        }

        public static byte[] Bytes(byte[] b, Tlv t) { return Bytes(b, t.Start, t.End - t.Start); }

        public static byte[] Bytes(byte[] b, int start, int len)
        {
            byte[] o = new byte[len];
            Array.Copy(b, start, o, 0, len);
            return o;
        }

        public static int ToInt32(byte[] b, Tlv t)
        {
            int v = 0;
            for (int i = t.Start; i < t.End; i++)
            {
                if (v > 0x00FFFFFF) throw new FormatException("DER: integer too large");
                v = (v << 8) | (b[i] & 0xFF);
            }
            return v;
        }

        public static BigInteger ToBigInteger(byte[] b, Tlv t)
        {
            // BigInteger takes little-endian two's complement; the extra zero keeps the value positive.
            byte[] le = new byte[t.End - t.Start + 1];
            try
            {
                for (int i = t.Start; i < t.End; i++) le[t.End - 1 - i] = b[i];
                return new BigInteger(le);
            }
            finally { Array.Clear(le, 0, le.Length); }        // a copy of a number of the key, the other way round
        }

        public static string ToOid(byte[] b, Tlv t)
        {
            if (t.End == t.Start) return "";
            ulong v = 0;
            StringBuilder sb = new StringBuilder();
            int first = b[t.Start] & 0xFF;
            sb.Append(first / 40).Append('.').Append(first % 40);
            for (int i = t.Start + 1; i < t.End; i++)
            {
                v = (v << 7) | ((ulong)b[i] & 0x7FUL);
                if ((b[i] & 0x80) == 0) { sb.Append('.').Append(v); v = 0; }
            }
            return sb.ToString();
        }

        // ---- writer -------------------------------------------------------------------------------

        public static byte[] Tlv(int tag, byte[] content)
        {
            MemoryStream ms = new MemoryStream();
            ms.WriteByte((byte)tag);
            int len = content.Length;
            if (len < 0x80) ms.WriteByte((byte)len);
            else if (len < 0x100) { ms.WriteByte(0x81); ms.WriteByte((byte)len); }
            else if (len < 0x10000) { ms.WriteByte(0x82); ms.WriteByte((byte)(len >> 8)); ms.WriteByte((byte)len); }
            else { ms.WriteByte(0x83); ms.WriteByte((byte)(len >> 16)); ms.WriteByte((byte)(len >> 8)); ms.WriteByte((byte)len); }
            ms.Write(content, 0, len);
            return ms.ToArray();
        }

        public static byte[] Concat(params byte[][] parts)
        {
            int n = 0;
            foreach (byte[] x in parts) n += x.Length;
            byte[] o = new byte[n];
            int p = 0;
            foreach (byte[] x in parts) { Array.Copy(x, 0, o, p, x.Length); p += x.Length; }
            return o;
        }

        public static byte[] Seq(params byte[][] parts) { return Tlv(0x30, Concat(parts)); }
        public static byte[] Set(params byte[][] parts) { return Tlv(0x31, Concat(parts)); }
        public static byte[] OctetString(byte[] b) { return Tlv(0x04, b); }
        public static byte[] Null() { return Tlv(0x05, new byte[0]); }

        public static byte[] Oid(string dotted)
        {
            string[] parts = dotted.Split('.');
            MemoryStream ms = new MemoryStream();
            ms.WriteByte((byte)(int.Parse(parts[0]) * 40 + int.Parse(parts[1])));
            for (int i = 2; i < parts.Length; i++)
            {
                long v = long.Parse(parts[i]);
                int shift = 0;
                for (long x = v; x > 0x7F; x >>= 7) shift += 7;
                for (; shift > 0; shift -= 7) ms.WriteByte((byte)(0x80 | ((v >> shift) & 0x7F)));
                ms.WriteByte((byte)(v & 0x7F));
            }
            return Tlv(0x06, ms.ToArray());
        }

        public static byte[] Integer(int v) { return Integer(new BigInteger(v)); }

        public static byte[] Integer(BigInteger v)
        {
            byte[] be = v.ToByteArray();
            try
            {
                Array.Reverse(be);
                int i = 0;
                while (i < be.Length - 1 && be[i] == 0 && (be[i + 1] & 0x80) == 0) i++;
                return Tlv(0x02, Bytes(be, i, be.Length - i));
            }
            finally { Array.Clear(be, 0, be.Length); }       // a copy of a number of the key
        }

        public static byte[] BmpString(string s)
        {
            byte[] o = new byte[s.Length * 2];
            for (int i = 0; i < s.Length; i++) { o[2 * i] = (byte)(s[i] >> 8); o[2 * i + 1] = (byte)(s[i] & 0xFF); }
            return Tlv(0x1E, o);
        }
    }

    internal interface IHmac : IDisposable
    {
        int Size { get; }
        byte[] ComputeHash(byte[] data);
    }

    internal sealed class FastHmac : IHmac
    {
        readonly HMAC h;
        public FastHmac(HMAC hmac) { h = hmac; }
        public int Size { get { return h.HashSize / 8; } }
        public byte[] ComputeHash(byte[] data) { return h.ComputeHash(data); }
        public void Dispose() { ((IDisposable)h).Dispose(); }
    }

    // HMAC over any HashAlgorithm. It cannot clone the padded-key state, so every hash pays one extra
    // block; used only for digests the platform HMAC classes do not offer, and in managed mode.
    internal sealed class SlowHmac : IHmac
    {
        readonly HashAlgorithm inner, outer;
        readonly byte[] ipad, opad;
        readonly int block;

        public SlowHmac(string hashName, byte[] key)
        {
            inner = Pkcs12.NewHash(hashName);
            outer = Pkcs12.NewHash(hashName);
            int size = inner.HashSize / 8;
            block = size > 32 ? 128 : 64;
            byte[] k = key;
            if (k.Length > block) k = HashOf(inner, k);
            ipad = new byte[block];
            opad = new byte[block];
            for (int i = 0; i < block; i++)
            {
                byte kb = i < k.Length ? k[i] : (byte)0;
                ipad[i] = (byte)(kb ^ 0x36);
                opad[i] = (byte)(kb ^ 0x5C);
            }
        }

        static byte[] HashOf(HashAlgorithm h, byte[] d) { return h.ComputeHash(d); }

        public int Size { get { return inner.HashSize / 8; } }

        public byte[] ComputeHash(byte[] data)
        {
            inner.Initialize();
            inner.TransformBlock(ipad, 0, block, ipad, 0);
            inner.TransformFinalBlock(data, 0, data.Length);
            byte[] first = inner.Hash;
            outer.Initialize();
            outer.TransformBlock(opad, 0, block, opad, 0);
            outer.TransformFinalBlock(first, 0, first.Length);
            return outer.Hash;
        }

        public void Dispose() { ((IDisposable)inner).Dispose(); ((IDisposable)outer).Dispose(); }
    }

    // RC2 (RFC 2268): needed only by legacy PKCS#12 certificate bags (RC2-40 / RC2-128). .NET Framework's
    // RC2CryptoServiceProvider cannot use a reduced effective key size, so this is managed as well.
    internal sealed class Rc2
    {
        static readonly int[] S = { 1, 2, 3, 5 };
        static readonly byte[] Pit = {
            0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
            0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
            0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
            0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
            0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
            0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
            0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
            0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
            0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
            0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
            0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
            0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
            0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
            0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
            0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
            0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad
        };
        readonly ushort[] k = new ushort[64];

        public Rc2(byte[] key, int effectiveBits)
        {
            int t = key.Length;
            int t8 = (effectiveBits + 7) / 8;
            int tm = 255 % (1 << (8 + effectiveBits - 8 * t8));
            byte[] l = new byte[128];
            Array.Copy(key, l, t);
            for (int i = t; i < 128; i++) l[i] = Pit[(l[i - 1] + l[i - t]) & 0xFF];
            l[128 - t8] = Pit[l[128 - t8] & tm];
            for (int i = 127 - t8; i >= 0; i--) l[i] = Pit[l[i + 1] ^ l[i + t8]];
            for (int i = 0; i < 64; i++) k[i] = (ushort)(l[2 * i] | (l[2 * i + 1] << 8));
        }

        public byte[] EncryptBlock(byte[] block)
        {
            int[] r = Words(block);
            int j = 0;
            for (int round = 0; round < 16; round++)
            {
                if (round == 5 || round == 11) Mash(r);
                for (int i = 0; i < 4; i++)
                {
                    int a = r[(i + 3) & 3], b = r[(i + 2) & 3], c = r[(i + 1) & 3];
                    r[i] = (ushort)Rol((r[i] + k[j] + (a & b) + ((~a) & c)) & 0xFFFF, S[i]);
                    j++;
                }
            }
            return Bytes(r);
        }

        public byte[] DecryptBlock(byte[] block)
        {
            int[] r = Words(block);
            int j = 63;
            for (int round = 15; round >= 0; round--)
            {
                for (int i = 3; i >= 0; i--)
                {
                    int a = r[(i + 3) & 3], b = r[(i + 2) & 3], c = r[(i + 1) & 3];
                    int x = Ror(r[i], S[i]);
                    r[i] = (ushort)((x - k[j] - (a & b) - ((~a) & c)) & 0xFFFF);
                    j--;
                }
                if (round == 11 || round == 5) Rmash(r);
            }
            return Bytes(r);
        }

        void Mash(int[] r)
        {
            for (int i = 0; i < 4; i++) r[i] = (ushort)((r[i] + k[r[(i + 3) & 3] & 63]) & 0xFFFF);
        }

        void Rmash(int[] r)
        {
            for (int i = 3; i >= 0; i--) r[i] = (ushort)((r[i] - k[r[(i + 3) & 3] & 63]) & 0xFFFF);
        }

        public byte[] EncryptCbc(byte[] data, byte[] iv)
        {
            int pad = 8 - data.Length % 8;
            byte[] padded = new byte[data.Length + pad];
            Array.Copy(data, padded, data.Length);
            for (int i = data.Length; i < padded.Length; i++) padded[i] = (byte)pad;
            return Cbc(padded, iv, true);
        }

        public byte[] DecryptCbc(byte[] data, byte[] iv)
        {
            if (data.Length == 0 || data.Length % 8 != 0) throw new CryptographicException("RC2: ciphertext is not a whole number of blocks");
            return Cbc(data, iv, false);
        }

        byte[] Cbc(byte[] data, byte[] iv, bool encrypt)
        {
            byte[] o = new byte[data.Length];
            byte[] prev = (byte[])iv.Clone();
            byte[] block = new byte[8];
            for (int off = 0; off < data.Length; off += 8)
            {
                Array.Copy(data, off, block, 0, 8);
                if (encrypt)
                {
                    for (int i = 0; i < 8; i++) block[i] ^= prev[i];
                    byte[] x = EncryptBlock(block);
                    Array.Copy(x, 0, o, off, 8);
                    Array.Copy(o, off, prev, 0, 8);
                }
                else
                {
                    byte[] x = DecryptBlock(block);
                    for (int i = 0; i < 8; i++) o[off + i] = (byte)(x[i] ^ prev[i]);
                    Array.Copy(data, off, prev, 0, 8);
                }
            }
            return o;
        }

        static int[] Words(byte[] b)
        {
            return new int[4] { b[0] | (b[1] << 8), b[2] | (b[3] << 8), b[4] | (b[5] << 8), b[6] | (b[7] << 8) };
        }

        static byte[] Bytes(int[] r)
        {
            return new byte[8] { (byte)r[0], (byte)(r[0] >> 8), (byte)r[1], (byte)(r[1] >> 8), (byte)r[2], (byte)(r[2] >> 8), (byte)r[3], (byte)(r[3] >> 8) };
        }

        static int Rol(int x, int n) { return ((x << n) | (ushort)(x >> (16 - n))) & 0xFFFF; }
        static int Ror(int x, int n) { return (((ushort)x >> n) | (x << (16 - n))) & 0xFFFF; }
    }

    // Where a keystore's reading time goes: its two key derivations (EJBCA: 204,800 single-block hash
    // operations per keystore). The general HashAlgorithm / HMAC classes pay a fixed overhead per call;
    // these loops do the same arithmetic with the compression functions called directly.
    internal static class FastKdf
    {
        static readonly uint[] Iv256 = Roots(2);
        static readonly uint[] K256 = Roots(3);
        internal static readonly bool Ready;

        static FastKdf()
        {
            try
            {
                // the FIPS 180-4 example vectors, before anything relies on the constants
                Ready = ToHex(Hash256(new byte[] { 0x61, 0x62, 0x63 })) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                    && ToHex(Hash256(new byte[0])) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
            }
            catch { Ready = false; }
        }

        static string ToHex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }

        // the fractional parts of the square (power 2) or cube (power 3) roots of the first 64 primes
        static uint[] Roots(int power)
        {
            uint[] r = new uint[64];
            int n = 2, i = 0;
            while (i < 64)
            {
                bool prime = true;
                for (int d = 2; d * d <= n; d++) if (n % d == 0) { prime = false; break; }
                if (prime)
                {
                    double x = Math.Pow(n, 1.0 / power);
                    r[i++] = (uint)((x - Math.Floor(x)) * 4294967296.0);
                }
                n++;
            }
            return r;
        }

        static uint Ror(uint x, int n) { return (x >> n) | (x << (32 - n)); }

        static void Compress256(uint[] s, byte[] block, int off)
        {
            uint[] w = new uint[64];
            for (int i = 0; i < 16; i++)
                w[i] = ((uint)block[off + 4 * i] << 24) | ((uint)block[off + 4 * i + 1] << 16) | ((uint)block[off + 4 * i + 2] << 8) | block[off + 4 * i + 3];
            for (int i = 16; i < 64; i++)
            {
                uint s0 = Ror(w[i - 15], 7) ^ Ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint s1 = Ror(w[i - 2], 17) ^ Ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            uint a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
            for (int i = 0; i < 64; i++)
            {
                uint S1 = Ror(e, 6) ^ Ror(e, 11) ^ Ror(e, 25);
                uint ch = (e & f) ^ (~e & g);
                uint t1 = h + S1 + ch + K256[i] + w[i];
                uint S0 = Ror(a, 2) ^ Ror(a, 13) ^ Ror(a, 22);
                uint maj = (a & b) ^ (a & c) ^ (b & c);
                uint t2 = S0 + maj;
                h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
            }
            s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
        }

        // finishes a message after `prefix` bytes (64) were already absorbed into `state`
        static byte[] Finish256(uint[] state, byte[] data, int prefix)
        {
            uint[] s = (uint[])state.Clone();
            byte[] tail = new byte[128];
            int full = 0;
            while (data.Length - full >= 64) { Compress256(s, data, full); full += 64; }
            int rest = data.Length - full;
            Array.Copy(data, full, tail, 0, rest);
            tail[rest] = 0x80;
            int padAt = rest < 56 ? 64 : 128;
            long bits = (long)(prefix + data.Length) * 8;
            for (int i = 0; i < 8; i++) tail[padAt - 1 - i] = (byte)(bits >> (8 * i));
            Compress256(s, tail, 0);
            if (padAt == 128) Compress256(s, tail, 64);
            byte[] o = new byte[32];
            for (int i = 0; i < 8; i++) { o[4 * i] = (byte)(s[i] >> 24); o[4 * i + 1] = (byte)(s[i] >> 16); o[4 * i + 2] = (byte)(s[i] >> 8); o[4 * i + 3] = (byte)s[i]; }
            return o;
        }

        public static byte[] Hash256(byte[] data) { return Finish256(Iv256, data, 0); }

        /// <summary>H applied `rounds` times: H(first), H(H(first)), ... (SHA-256).</summary>
        public static byte[] Sha256Chain(byte[] first, int rounds)
        {
            if (rounds <= 0) throw new ArgumentOutOfRangeException("rounds");
            byte[] a = Hash256(first);
            for (int r = 1; r < rounds; r++) a = Finish256(Iv256, a, 0);
            return a;
        }

        /// <summary>H applied `rounds` times: H(first), H(H(first)), ... (SHA-1). Every hash starts from
        /// the initial state; only the 20-byte message changes.</summary>
        public static byte[] Sha1Chain(byte[] first, int rounds)
        {
            if (rounds <= 0) throw new ArgumentOutOfRangeException("rounds");
            byte[] digest;
            using (System.Security.Cryptography.SHA1 sha = new System.Security.Cryptography.SHA1Managed()) digest = sha.ComputeHash(first);
            byte[] block = new byte[64];
            uint[] w = new uint[80];
            block[20] = 0x80;                      // padding of a 20-byte message ...
            block[63] = 160;                       // ... whose length is 160 bits
            for (int r = 1; r < rounds; r++)
            {
                Array.Copy(digest, block, 20);
                digest = Sha1Block(block, w);
            }
            return digest;
        }

        // SHA-1 of the 20-byte message padded into block
        static byte[] Sha1Block(byte[] block, uint[] w)
        {
            for (int i = 0; i < 16; i++)
                w[i] = ((uint)block[4 * i] << 24) | ((uint)block[4 * i + 1] << 16) | ((uint)block[4 * i + 2] << 8) | block[4 * i + 3];
            for (int i = 16; i < 80; i++) { uint x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (x << 1) | (x >> 31); }
            uint a = 0x67452301, b = 0xEFCDAB89, c = 0x98BADCFE, d = 0x10325476, e = 0xC3D2E1F0;
            for (int i = 0; i < 80; i++)
            {
                uint f, k;
                if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
                else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
                else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
                else { f = b ^ c ^ d; k = 0xCA62C1D6; }
                uint t = ((a << 5) | (a >> 27)) + f + e + k + w[i];
                e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
            }
            byte[] o = new byte[20];
            uint[] h = { a + 0x67452301, b + 0xEFCDAB89, c + 0x98BADCFE, d + 0x10325476, e + 0xC3D2E1F0 };
            for (int i = 0; i < 5; i++)
            {
                o[4 * i] = (byte)(h[i] >> 24); o[4 * i + 1] = (byte)(h[i] >> 16); o[4 * i + 2] = (byte)(h[i] >> 8); o[4 * i + 3] = (byte)h[i];
            }
            return o;
        }

        /// <summary>PBKDF2 with HMAC-SHA256 (RFC 8018 5.2). The two states after the ipad / opad blocks
        /// are computed once; every iteration is then two compressions.</summary>
        public static byte[] Pbkdf2HmacSha256(byte[] password, byte[] salt, int iterations, int keyLength)
        {
            byte[] key = password;
            if (key.Length > 64) key = Hash256(key);
            byte[] ipad = new byte[64], opad = new byte[64];
            try
            {
                for (int i = 0; i < key.Length; i++) { ipad[i] = (byte)(key[i] ^ 0x36); opad[i] = (byte)(key[i] ^ 0x5C); }
                for (int i = key.Length; i < 64; i++) { ipad[i] = 0x36; opad[i] = 0x5C; }
                uint[] istate = (uint[])Iv256.Clone(), ostate = (uint[])Iv256.Clone();
                Compress256(istate, ipad, 0);
                Compress256(ostate, opad, 0);

                byte[] result = new byte[keyLength];
                byte[] message = new byte[salt.Length + 4];
                Array.Copy(salt, message, salt.Length);
                byte[] u = new byte[32], t = new byte[32];
                int done = 0;
                for (int i = 1; done < keyLength; i++)
                {
                    message[salt.Length] = (byte)(i >> 24);
                    message[salt.Length + 1] = (byte)(i >> 16);
                    message[salt.Length + 2] = (byte)(i >> 8);
                    message[salt.Length + 3] = (byte)i;
                    u = Finish256(ostate, Finish256(istate, message, 64), 64);
                    Array.Copy(u, t, 32);
                    for (int j = 1; j < iterations; j++)
                    {
                        u = Finish256(ostate, Finish256(istate, u, 64), 64);
                        for (int k = 0; k < 32; k++) t[k] ^= u[k];
                    }
                    int n = Math.Min(32, keyLength - done);
                    Array.Copy(t, 0, result, done, n);
                    done += n;
                }
                Array.Clear(u, 0, 32); Array.Clear(t, 0, 32);
                return result;
            }
            finally
            {
                // the pads carry the password, byte for byte, under a constant
                Array.Clear(ipad, 0, ipad.Length); Array.Clear(opad, 0, opad.Length);
                if (!ReferenceEquals(key, password)) Array.Clear(key, 0, key.Length);
            }
        }
    }

    public static class Pkcs12
    {
        // When false (default), AES / 3DES / RC2 and SHA come from the platform's stateless symmetric
        // implementations (fast, FIPS-capable; they never persist anything). When true, every primitive
        // used by a PBES2 keystore is managed code (AesManaged, SHA*Managed, own HMAC): slower.
        public static bool UseManagedSymmetric;
        // True (default): the PKCS#12 KDF and PBKDF2-HMAC-SHA256 use direct SHA-1 / SHA-256 compressions
        // instead of one HashAlgorithm / HMAC call per iteration.
        public static bool UseFastKdf = true;

        public const string OidData = "1.2.840.113549.1.7.1";
        public const string OidEncryptedData = "1.2.840.113549.1.7.6";
        public const string OidCertBag = "1.2.840.113549.1.12.10.1.3";
        public const string OidPkcs8ShroudedKeyBag = "1.2.840.113549.1.12.10.1.2";
        public const string OidKeyBag = "1.2.840.113549.1.12.10.1.1";
        public const string OidX509Certificate = "1.2.840.113549.1.9.22.1";
        public const string OidFriendlyName = "1.2.840.113549.1.9.20";
        public const string OidLocalKeyId = "1.2.840.113549.1.9.21";
        public const string OidRsaEncryption = "1.2.840.113549.1.1.1";
        public const string OidPbes2 = "1.2.840.113549.1.5.13";
        public const string OidPbkdf2 = "1.2.840.113549.1.5.12";
        public const string OidAes128Cbc = "2.16.840.1.101.3.4.1.2";
        public const string OidAes192Cbc = "2.16.840.1.101.3.4.1.22";
        public const string OidAes256Cbc = "2.16.840.1.101.3.4.1.42";
        public const string OidDesEde3Cbc = "1.2.840.113549.3.7";
        public const string OidSha1 = "1.3.14.3.2.26";
        public const string OidSha224 = "2.16.840.1.101.3.4.2.4";
        public const string OidSha256 = "2.16.840.1.101.3.4.2.1";
        public const string OidSha384 = "2.16.840.1.101.3.4.2.2";
        public const string OidSha512 = "2.16.840.1.101.3.4.2.3";
        public const string OidHmacWithSha1 = "1.2.840.113549.2.7";
        public const string OidHmacWithSha224 = "1.2.840.113549.2.8";
        public const string OidHmacWithSha256 = "1.2.840.113549.2.9";
        public const string OidHmacWithSha384 = "1.2.840.113549.2.10";
        public const string OidHmacWithSha512 = "1.2.840.113549.2.11";
        public const string OidPbeShaRc4128 = "1.2.840.113549.1.12.1.1";
        public const string OidPbeShaRc440 = "1.2.840.113549.1.12.1.2";
        public const string OidPbeSha3Des = "1.2.840.113549.1.12.1.3";
        public const string OidPbeSha2Des = "1.2.840.113549.1.12.1.4";
        public const string OidPbeShaRc2128 = "1.2.840.113549.1.12.1.5";
        public const string OidPbeShaRc240 = "1.2.840.113549.1.12.1.6";

        // ---- public API -----------------------------------------------------------------------------

        public static Pkcs12Content Read(byte[] pfx, string password)
        {
            using (Pwd pwd = Pwd.FromString(password)) return Read(pfx, pwd);
        }

        /// <summary>The same with the password as a SecureString: its text never becomes a managed String,
        /// only bytes, and those are zeroed when the keystore has been read.</summary>
        public static Pkcs12Content Read(byte[] pfx, SecureString password)
        {
            using (Pwd pwd = Pwd.FromSecureString(password)) return Read(pfx, pwd);
        }

        static Pkcs12Content Read(byte[] pfx, Pwd pwd)
        {
            if (pfx == null || pfx.Length < 2) throw new FormatException("PKCS#12: no data");
            if (pfx[0] != 0x30) throw new FormatException("PKCS#12: not a PFX structure");
            Pkcs12Content info = new Pkcs12Content();
            try
            {
                Tlv outer = Der.Read(pfx, 0, pfx.Length);
                int p = outer.Start;
                Tlv version = Der.Read(pfx, p, outer.End); p = version.Next;
                Tlv authSafe = Der.Read(pfx, p, outer.End); p = authSafe.Next;
                Tlv macData = (p < outer.End) ? Der.Read(pfx, p, outer.End) : new Tlv();

                byte[] content = ReadContentInfoData(pfx, authSafe);
                try
                {
                    if (macData.Tag == 0x30)
                    {
                        info.HasMac = true;
                        if (!VerifyMac(pfx, macData, content, pwd, info.Schemes))
                            throw new CryptographicException("PKCS#12: the MAC does not verify (wrong password or damaged keystore).");
                        info.MacVerified = true;
                    }

                    Tlv seq = Der.Read(content, 0, content.Length);
                    if (seq.Tag != 0x30) throw new FormatException("PKCS#12: AuthenticatedSafe is not a SEQUENCE");
                    for (int q = seq.Start; q < seq.End; )
                    {
                        Tlv ci = Der.Read(content, q, seq.End); q = ci.Next;
                        string type = ContentType(content, ci);
                        Tlv value = Explicit0(content, ci);
                        if (type == OidData)
                        {
                            // SafeContents that are not encrypted as a whole - a key bag in them is in plain
                            byte[] sc = ReadOctetString(content, value.Start, value.End);
                            try { ParseSafeContents(sc, pwd, info); } finally { Array.Clear(sc, 0, sc.Length); }
                        }
                        else if (type == OidEncryptedData)
                        {
                            // EncryptedData ::= SEQUENCE { version, EncryptedContentInfo }
                            Tlv ed = Der.Read(content, value.Start, value.End);
                            int r = ed.Start;
                            Tlv ver = Der.Read(content, r, ed.End); r = ver.Next;
                            Tlv eci = Der.Read(content, r, ed.End);
                            int s = eci.Start;
                            Tlv ct = Der.Read(content, s, eci.End); s = ct.Next;        // contentType (id-data)
                            Tlv alg = Der.Read(content, s, eci.End); s = alg.Next;      // AlgorithmIdentifier
                            Tlv enc = Der.Read(content, s, eci.End);                     // [0] IMPLICIT encryptedContent
                            byte[] plain = DecryptScheme(content, alg, ReadImplicitOctets(content, enc), pwd, 1, info.Schemes);
                            try { ParseSafeContents(plain, pwd, info); } finally { Array.Clear(plain, 0, plain.Length); }
                        }
                        else
                        {
                            throw new NotSupportedException("PKCS#12: ContentInfo type " + type + " is not supported");
                        }
                    }
                    return info;
                }
                finally { Array.Clear(content, 0, content.Length); }
            }
            catch
            {
                // whatever was taken out of the keystore before the error belongs to nobody: zero it
                info.Clear();
                throw;
            }
        }

        /// <summary>The iteration counts EJBCA 9.6.3 protects its own keystores with: 51,200 for the
        /// encryption, 102,400 for the MAC. What every keystore is built with that becomes a file or that a
        /// password of a person protects.</summary>
        public const int EjbcaEncryptionIterations = 51200;
        public const int EjbcaMacIterations = 102400;

        /// <summary>The iteration count OpenSSL's `pkcs12 -export` writes by default, for the encryption and
        /// for the MAC alike. For a keystore that never leaves memory and has a random password only.</summary>
        public const int OpenSslIterations = 2048;

        /// <summary>Builds a PKCS#12 holding one certificate and its RSA key: PBES2 with AES-256-CBC and
        /// PBKDF2-HMAC-SHA256 for both bags, HMAC-SHA256 MAC. The certificate sits in an encryptedData
        /// ContentInfo and the key in a data ContentInfo, the layout Windows and Java both produce.</summary>
        public static byte[] Build(byte[] certificateDer, RsaPrivateKey key, string password, string friendlyName)
        {
            return Build(certificateDer, key, password, friendlyName, EjbcaEncryptionIterations, EjbcaMacIterations);
        }

        public static byte[] Build(byte[] certificateDer, RsaPrivateKey key, SecureString password, string friendlyName)
        {
            return Build(certificateDer, key, password, friendlyName, EjbcaEncryptionIterations, EjbcaMacIterations);
        }

        /// <summary>The same with the iteration counts named: EjbcaEncryptionIterations and
        /// EjbcaMacIterations by default, OpenSslIterations for both where speed matters more.</summary>
        public static byte[] Build(byte[] certificateDer, RsaPrivateKey key, string password, string friendlyName, int encryptionIterations, int macIterations)
        {
            using (Pwd pwd = Pwd.FromString(password)) return Build(certificateDer, key, pwd, friendlyName, encryptionIterations, macIterations);
        }

        /// <summary>The same with the password as a SecureString: its text never becomes a managed String.</summary>
        public static byte[] Build(byte[] certificateDer, RsaPrivateKey key, SecureString password, string friendlyName, int encryptionIterations, int macIterations)
        {
            using (Pwd pwd = Pwd.FromSecureString(password)) return Build(certificateDer, key, pwd, friendlyName, encryptionIterations, macIterations);
        }

        static byte[] Build(byte[] certificateDer, RsaPrivateKey key, Pwd pwd, string friendlyName, int encryptionIterations, int macIterations)
        {
            if (key == null || key.IsCleared) throw new InvalidOperationException("No private key to build the keystore around.");
            if (encryptionIterations < 1 || macIterations < 1) throw new ArgumentOutOfRangeException("iterations");
            byte[] keyPkcs8 = key.Internal;
            byte[] pwd8 = pwd.Utf8;
            byte[] pwdBmp = pwd.Bmp;
            byte[] keyId;
            using (SHA1 sha = new SHA1CryptoServiceProvider()) keyId = sha.ComputeHash(certificateDer);

            byte[] saltKey = Random(20), saltCerts = Random(20), macSalt = Random(20);
            byte[] ivKey = Random(16), ivCerts = Random(16);

            // certificate: CertBag in an encrypted SafeContents
            byte[] certBag = Der.Seq(
                Der.Oid(OidCertBag),
                Der.Tlv(0xA0, Der.Seq(Der.Oid(OidX509Certificate), Der.Tlv(0xA0, Der.OctetString(certificateDer)))),
                Attributes(keyId, friendlyName));
            byte[] certKey = Pbkdf2(pwd8, saltCerts, encryptionIterations, 32, OidHmacWithSha256);
            byte[] certCipher = Transform(NewAes(), certKey, ivCerts, Der.Seq(certBag), true);
            byte[] encryptedData = Der.Seq(
                Der.Integer(0),
                Der.Seq(
                    Der.Oid(OidData),
                    Pbes2(OidAes256Cbc, saltCerts, encryptionIterations, 32, OidHmacWithSha256, ivCerts),
                    Der.Tlv(0x80, certCipher)));

            // key: PKCS8ShroudedKeyBag
            byte[] keyKey = Pbkdf2(pwd8, saltKey, encryptionIterations, 32, OidHmacWithSha256);
            byte[] keyCipher = Transform(NewAes(), keyKey, ivKey, keyPkcs8, true);
            byte[] shrouded = Der.Seq(Pbes2(OidAes256Cbc, saltKey, encryptionIterations, 32, OidHmacWithSha256, ivKey), Der.OctetString(keyCipher));
            byte[] keyBag = Der.Seq(
                Der.Oid(OidPkcs8ShroudedKeyBag),
                Der.Tlv(0xA0, shrouded),
                Attributes(keyId, friendlyName));

            byte[] authenticatedSafe = Der.Seq(
                Der.Seq(Der.Oid(OidEncryptedData), Der.Tlv(0xA0, encryptedData)),
                Der.Seq(Der.Oid(OidData), Der.Tlv(0xA0, Der.OctetString(Der.Seq(keyBag)))));

            byte[] macKey = Pkcs12Kdf("SHA256", pwdBmp, macSalt, macIterations, 3, 32);
            try
            {
                byte[] mac = Hmac("SHA256", macKey, authenticatedSafe);
                // The MAC's DigestInformation carries the plain digest OID (what OpenSSL, Java and EJBCA write);
                // the hmacWithSHA256 OID is only correct inside the PBKDF2 parameters.
                byte[] macData = Der.Seq(
                    Der.Seq(Der.Seq(Der.Oid(OidSha256), Der.Null()), Der.OctetString(mac)),
                    Der.OctetString(macSalt),
                    Der.Integer(macIterations));

                return Der.Seq(
                    Der.Integer(3),
                    Der.Seq(Der.Oid(OidData), Der.Tlv(0xA0, Der.OctetString(authenticatedSafe))),
                    macData);
            }
            finally
            {
                // the keys that were derived from the password (the password's own bytes belong to Pwd)
                Array.Clear(certKey, 0, certKey.Length);
                Array.Clear(keyKey, 0, keyKey.Length);
                Array.Clear(macKey, 0, macKey.Length);
            }
        }

        /// <summary>Converts a CAPI PRIVATEKEYBLOB (little-endian words) into a PKCS#8 PrivateKeyInfo.</summary>
        public static RsaPrivateKey RsaPrivateFromCapiBlob(byte[] blob)
        {
            if (blob == null || blob.Length < 20) throw new FormatException("CAPI blob: too short");
            // BLOBHEADER { bType = 0x07 (PRIVATEKEYBLOB; 0x06 is the PUBLICKEYBLOB), bVersion = 2, reserved, aiKeyAlg },
            // RSAPUBKEY { magic = "RSA2" (private key with a 32-bit exponent), bitlen, pubexp }, then the words.
            if (blob[0] != 0x07 || blob[1] != 0x02) throw new FormatException("CAPI blob: not a PRIVATEKEYBLOB (version 2)");
            if (BitConverter.ToUInt32(blob, 8) != 0x32415352) throw new FormatException("CAPI blob: not an RSA private key with a 32-bit exponent (magic \"RSA2\")");
            int bits = BitConverter.ToInt32(blob, 12);
            if (bits < 512 || bits > 16384 || (bits & 0x1F) != 0) throw new FormatException("CAPI blob: unsupported modulus size " + bits);
            int len = bits / 8, half = bits / 16;
            if (blob.Length < 20 + len + 5 * half + len) throw new FormatException("CAPI blob: truncated");
            BigInteger e = default(BigInteger), n = e, p = e, q = e, dp = e, dq = e, qinv = e, d = e;
            try
            {
                e = LittleEndian(blob, 16, 4);
                int o = 20;
                n = LittleEndian(blob, o, len); o += len;
                p = LittleEndian(blob, o, half); o += half;
                q = LittleEndian(blob, o, half); o += half;
                dp = LittleEndian(blob, o, half); o += half;
                dq = LittleEndian(blob, o, half); o += half;
                qinv = LittleEndian(blob, o, half); o += half;
                d = LittleEndian(blob, o, len);
                byte[] pkcs8 = Der.Seq(
                    Der.Integer(0),
                    Der.Seq(Der.Oid(OidRsaEncryption), Der.Null()),
                    Der.OctetString(Der.Seq(Der.Integer(0), Der.Integer(n), Der.Integer(e), Der.Integer(d),
                        Der.Integer(p), Der.Integer(q), Der.Integer(dp), Der.Integer(dq), Der.Integer(qinv))));
                return Wrap(ParseRsaKey(pkcs8, null, null));
            }
            finally
            {
                // the numbers taken from the blob are the key's: the key object keeps its own (parsed from the
                // PKCS#8), these are wiped
                Pkcs12.Wipe(ref e); Pkcs12.Wipe(ref n); Pkcs12.Wipe(ref p); Pkcs12.Wipe(ref q);
                Pkcs12.Wipe(ref dp); Pkcs12.Wipe(ref dq); Pkcs12.Wipe(ref qinv); Pkcs12.Wipe(ref d);
            }
        }

        /// <summary>Mathematical proof that an RSA private key belongs to a certificate. Returns null when it
        /// does, otherwise the first failed check.</summary>
        public static string VerifyKeyMatchesCertificate(byte[] certificateDer, RsaPrivateKey key)
        {
            if (key == null || key.IsCleared) return "no private key was given";
            try
            {
                RsaKeyEntry k = key.Entry;
                Tlv cert = Der.Read(certificateDer, 0, certificateDer.Length);
                Tlv tbs = Der.Read(certificateDer, cert.Start, cert.End);
                int p = tbs.Start;
                Tlv t = Der.Read(certificateDer, p, tbs.End);
                if (t.Tag == 0xA0) t = Der.Read(certificateDer, t.Next, tbs.End);     // [0] EXPLICIT version
                p = t.Next;                                                           // serialNumber
                p = Der.Read(certificateDer, p, tbs.End).Next;                        // signature AlgorithmIdentifier
                p = Der.Read(certificateDer, p, tbs.End).Next;                        // issuer
                p = Der.Read(certificateDer, p, tbs.End).Next;                        // validity
                p = Der.Read(certificateDer, p, tbs.End).Next;                        // subject
                Tlv spki = Der.Read(certificateDer, p, tbs.End);
                if (spki.Tag != 0x30) throw new FormatException("certificate: SubjectPublicKeyInfo expected");
                int q = spki.Start;
                Tlv algId = Der.Read(certificateDer, q, spki.End); q = algId.Next;
                Tlv algOid = Der.Read(certificateDer, algId.Start, algId.End);
                string alg = Der.ToOid(certificateDer, algOid);
                if (alg != OidRsaEncryption) return "the certificate's subject public key is not RSA (" + alg + ")";
                Tlv bits = Der.Read(certificateDer, q, spki.End);
                if (bits.Tag != 0x03 || bits.End - bits.Start < 2) throw new FormatException("certificate: BIT STRING subjectPublicKey expected");
                byte[] pk = Der.Bytes(certificateDer, bits.Start + 1, bits.End - bits.Start - 1);
                Tlv rsaPub = Der.Read(pk, 0, pk.Length);
                int r = rsaPub.Start;
                // Every intermediate value is a number of the key (the product is the modulus, e * d - 1 gives
                // d): each is kept in a local, and the locals are wiped at the end.
                BigInteger n = default(BigInteger), e = n;
                BigInteger t1 = n, t2 = n, t3 = n, t4 = n;
                try
                {
                    n = Big(pk, ref r, rsaPub.End);
                    e = Big(pk, ref r, rsaPub.End);

                    if (k.P <= 1 || k.Q <= 1) return "p or q is not greater than 1";
                    t1 = k.P * k.Q;
                    bool pqOk = t1 == k.N;
                    Pkcs12.Wipe(ref t1);
                    if (!pqOk) return "p * q does not equal the modulus";
                    if (k.N != n) return "the key's modulus differs from the certificate's";
                    if (k.E != e) return "the key's public exponent differs from the certificate's";
                    if (k.D <= 0) return "the private exponent is not positive";
                    t1 = k.P - 1; t2 = k.Q - 1;
                    t3 = k.E * k.D - 1;
                    bool edP = (t3 % t1) == 0;
                    bool edQ = (t3 % t2) == 0;
                    Pkcs12.Wipe(ref t3);
                    if (!edP) return "e * d is not 1 modulo (p - 1)";
                    if (!edQ) return "e * d is not 1 modulo (q - 1)";
                    if (k.DP == 0 || k.DQ == 0 || k.InverseQ == 0) return "the CRT parameters are absent";
                    t3 = k.D % t1; t4 = k.D % t2;
                    bool dpOk = k.DP == t3, dqOk = k.DQ == t4;
                    Pkcs12.Wipe(ref t3); Pkcs12.Wipe(ref t4);
                    if (!dpOk) return "dP is not d modulo (p - 1)";
                    if (!dqOk) return "dQ is not d modulo (q - 1)";
                    t3 = k.InverseQ * k.Q;
                    t4 = t3 % k.P;
                    bool invOk = t4 == 1;
                    Pkcs12.Wipe(ref t3); Pkcs12.Wipe(ref t4);
                    if (!invOk) return "qInv is not the inverse of q modulo p";
                    return null;
                }
                finally
                {
                    Pkcs12.Wipe(ref n); Pkcs12.Wipe(ref e);
                    Pkcs12.Wipe(ref t1); Pkcs12.Wipe(ref t2); Pkcs12.Wipe(ref t3); Pkcs12.Wipe(ref t4);
                }
            }
            catch (FormatException ex) { return ex.Message; }
            catch (NotSupportedException ex) { return ex.Message; }
        }

        /// <summary>The layout Java keystores and old Windows exports used: certificates under
        /// pbeWithSHAAnd40BitRC2-CBC, the key under pbeWithSHAAnd3-KeyTripleDES-CBC, HMAC-SHA-1 MAC.
        /// Only to produce a legacy test file.</summary>
        public static byte[] BuildLegacy(byte[] certificateDer, byte[] keyPkcs8, string password, string friendlyName)
        {
            const int iterations = 2048;
            using (Pwd pwd = Pwd.FromString(password))
            {
            byte[] bmp = pwd.Bmp;
            byte[] keyId;
            using (SHA1 sha = new SHA1CryptoServiceProvider()) keyId = sha.ComputeHash(certificateDer);
            byte[] saltKey = Random(8), saltCerts = Random(8), macSalt = Random(8);

            byte[] certBag = Der.Seq(
                Der.Oid(OidCertBag),
                Der.Tlv(0xA0, Der.Seq(Der.Oid(OidX509Certificate), Der.Tlv(0xA0, Der.OctetString(certificateDer)))),
                Attributes(keyId, friendlyName));
            byte[] certCipher = new Rc2(Pkcs12Kdf("SHA1", bmp, saltCerts, iterations, 1, 5), 40)
                .EncryptCbc(Der.Seq(certBag), Pkcs12Kdf("SHA1", bmp, saltCerts, iterations, 2, 8));
            byte[] encryptedData = Der.Seq(
                Der.Integer(0),
                Der.Seq(
                    Der.Oid(OidData),
                    Der.Seq(Der.Oid(OidPbeShaRc240), Der.Seq(Der.OctetString(saltCerts), Der.Integer(iterations))),
                    Der.Tlv(0x80, certCipher)));

            byte[] keyCipher = Transform(TripleDES.Create(), Pkcs12Kdf("SHA1", bmp, saltKey, iterations, 1, 24),
                Pkcs12Kdf("SHA1", bmp, saltKey, iterations, 2, 8), keyPkcs8, true);
            byte[] shrouded = Der.Seq(
                Der.Seq(Der.Oid(OidPbeSha3Des), Der.Seq(Der.OctetString(saltKey), Der.Integer(iterations))),
                Der.OctetString(keyCipher));
            byte[] keyBag = Der.Seq(Der.Oid(OidPkcs8ShroudedKeyBag), Der.Tlv(0xA0, shrouded), Attributes(keyId, friendlyName));

            byte[] authenticatedSafe = Der.Seq(
                Der.Seq(Der.Oid(OidEncryptedData), Der.Tlv(0xA0, encryptedData)),
                Der.Seq(Der.Oid(OidData), Der.Tlv(0xA0, Der.OctetString(Der.Seq(keyBag)))));
            byte[] mac = Hmac("SHA1", Pkcs12Kdf("SHA1", bmp, macSalt, iterations, 3, 20), authenticatedSafe);
            byte[] macData = Der.Seq(
                Der.Seq(Der.Seq(Der.Oid(OidSha1), Der.Null()), Der.OctetString(mac)),
                Der.OctetString(macSalt),
                Der.Integer(iterations));
            return Der.Seq(Der.Integer(3), Der.Seq(Der.Oid(OidData), Der.Tlv(0xA0, Der.OctetString(authenticatedSafe))), macData);
            }
        }

        /// <summary>Runs the eight test vectors of RFC 2268 section 5 through the managed RC2.</summary>
        public static string Rc2SelfTest()
        {
            string[] keys = { "0000000000000000", "ffffffffffffffff", "3000000000000000", "88", "88bca90e90875a",
                              "88bca90e90875a7f0f79c384627bafb2", "88bca90e90875a7f0f79c384627bafb2",
                              "88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e" };
            int[] bits = { 63, 64, 64, 64, 64, 64, 128, 129 };
            string[] plain = { "0000000000000000", "ffffffffffffffff", "1000000000000001", "0000000000000000",
                               "0000000000000000", "0000000000000000", "0000000000000000", "0000000000000000" };
            string[] cipher = { "ebb773f993278eff", "278b27e42e2f0d49", "30649edf9be7d2c2", "61a8a244adacccf0",
                                "6ccf4308974c267f", "1a807d272bbe5db1", "2269552ab0f85ca6", "5b78d3a43dfff1f1" };
            int ok = 0;
            for (int i = 0; i < keys.Length; i++)
            {
                Rc2 r = new Rc2(Hex(keys[i]), bits[i]);
                byte[] e = r.EncryptBlock(Hex(plain[i]));
                byte[] d = r.DecryptBlock(Hex(cipher[i]));
                if (ToHex(e) == cipher[i] && ToHex(d) == plain[i]) ok++;
            }
            return ok + " of " + keys.Length + " RFC 2268 test vectors passed";
        }

        static string ToHex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }

        static byte[] Hex(string hex)
        {
            byte[] b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16);
            return b;
        }

        /// <summary>Encrypts with the managed RC2 in CBC mode and says whether decrypting gives the data back.</summary>
        public static byte[] Rc2CbcRoundTrip(byte[] key, int effectiveBits, byte[] iv, byte[] data, out bool roundTrip)
        {
            Rc2 r = new Rc2(key, effectiveBits);
            byte[] ct = r.EncryptCbc(data, iv);
            byte[] back = r.DecryptCbc(ct, iv);
            int pad = back[back.Length - 1];
            roundTrip = back.Length == data.Length + pad && pad >= 1 && pad <= 8;
            for (int i = 0; roundTrip && i < data.Length; i++) roundTrip = back[i] == data[i];
            return ct;
        }

        /// <summary>For tests only: the same keystore the way BouncyCastle stores one, taken further - BER,
        /// every constructed element without a length (ended by 00 00), every OCTET STRING longer than
        /// <paramref name="segment"/> octets cut into pieces of that many (0: none cut).</summary>
        public static byte[] ToBerForTest(byte[] pfx, int segment)
        {
            MemoryStream ms = new MemoryStream();
            WriteBer(pfx, 0, pfx.Length, segment, ms);
            return ms.ToArray();
        }

        // Writes the element at p into the stream; returns where the next one begins
        static int WriteBer(byte[] b, int p, int limit, int segment, MemoryStream into)
        {
            Tlv t = Der.Read(b, p, limit);
            if ((t.Tag & 0x20) != 0)
            {
                into.WriteByte((byte)t.Tag);
                into.WriteByte(0x80);
                for (int q = t.Start; q < t.End; ) q = WriteBer(b, q, t.End, segment, into);
                into.WriteByte(0x00);
                into.WriteByte(0x00);
            }
            else if (t.Tag == 0x04 && segment > 0 && t.End - t.Start > segment)
            {
                into.WriteByte(0x24);
                into.WriteByte(0x80);
                for (int s = t.Start; s < t.End; s += segment)
                {
                    int n = Math.Min(segment, t.End - s);
                    into.WriteByte(0x04);
                    if (n < 0x80) into.WriteByte((byte)n);
                    else
                    {
                        into.WriteByte(0x82);
                        into.WriteByte((byte)(n >> 8));
                        into.WriteByte((byte)n);
                    }
                    into.Write(b, s, n);
                }
                into.WriteByte(0x00);
                into.WriteByte(0x00);
            }
            else
            {
                into.Write(b, p, t.Next - p);
            }
            return t.Next;
        }

        public static byte[] Sha1ChainForTest(byte[] first, int rounds) { return FastKdf.Sha1Chain(first, rounds); }

        /// <summary>Whether two keys are the same RSA private key: every parameter is compared.</summary>
        public static bool KeysEqual(RsaPrivateKey a, RsaPrivateKey b)
        {
            if (a == null || b == null || a.IsCleared || b.IsCleared) return false;
            RsaKeyEntry x = a.Entry, y = b.Entry;
            return x.N == y.N && x.E == y.E && x.D == y.D && x.P == y.P && x.Q == y.Q
                && x.DP == y.DP && x.DQ == y.DQ && x.InverseQ == y.InverseQ;
        }

        /// <summary>SHA-256 over the key in one canonical form (the RSAPrivateKey integers, each encoded as the
        /// fewest bytes possible): the same key gives the same value whoever encoded it. A hash of the key
        /// does not reveal it, so this can go into a journal.</summary>
        public static byte[] KeySha256(RsaPrivateKey key)
        {
            if (key == null || key.IsCleared) return null;
            RsaKeyEntry k = key.Entry;
            // the canonical form is the key in plain: it is hashed and zeroed at once
            byte[] canon = Der.Seq(Der.Integer(0), Der.Integer(k.N), Der.Integer(k.E), Der.Integer(k.D), Der.Integer(k.P),
                Der.Integer(k.Q), Der.Integer(k.DP), Der.Integer(k.DQ), Der.Integer(k.InverseQ));
            try { using (SHA256 sha = new SHA256CryptoServiceProvider()) return sha.ComputeHash(canon); }
            finally { Array.Clear(canon, 0, canon.Length); }
        }

        /// <summary>SHA-256 over the key in one canonical form, as lower-case hex.</summary>
        public static string KeySha256Hex(RsaPrivateKey key)
        {
            byte[] h = KeySha256(key);
            return h == null ? null : BitConverter.ToString(h).Replace("-", "").ToLowerInvariant();
        }

        // System.Numerics.BigInteger keeps a number in a private array of 32-bit words. There is no way to
        // zero it through its interface, so the array is found by reflection and cleared; where that is not
        // possible the number is only dropped (the PKCS#8 bytes of the key are zeroed either way).
        static readonly FieldInfo BitsField = typeof(BigInteger).GetField("_bits", BindingFlags.NonPublic | BindingFlags.Instance);

        internal static void Wipe(ref BigInteger x)
        {
            try
            {
                uint[] bits = BitsField == null ? null : BitsField.GetValue(x) as uint[];
                if (bits != null) Array.Clear(bits, 0, bits.Length);
            }
            catch { }
            x = default(BigInteger);
        }

        /// <summary>A PKCS#8 RSA private key as the module's key object (checked on the way in: RSA, two primes).</summary>
        public static RsaPrivateKey WrapKey(byte[] keyPkcs8) { return Wrap(ParseRsaKey(keyPkcs8, null, null)); }

        /// <summary>The index in content.Certificates of the certificate the key belongs to, or -1.</summary>
        public static int CertificateOfKey(Pkcs12Content content, int keyIndex)
        {
            for (int i = 0; i < content.Certificates.Count; i++)
                if (VerifyKeyMatchesCertificate(content.Certificates[i].Der, content.Keys[keyIndex]) == null) return i;
            return -1;
        }

        static RsaPrivateKey Wrap(RsaKeyEntry entry) { return new RsaPrivateKey(entry, entry.Pkcs8); }

        // ---- PFX structure ----------------------------------------------------------------------------

        static string ContentType(byte[] b, Tlv contentInfo)
        {
            Tlv oid = Der.Read(b, contentInfo.Start, contentInfo.End);
            if (oid.Tag != 0x06) throw new FormatException("PKCS#12: ContentInfo contentType is not an OID");
            return Der.ToOid(b, oid);
        }

        static Tlv Explicit0(byte[] b, Tlv contentInfo)
        {
            Tlv oid = Der.Read(b, contentInfo.Start, contentInfo.End);
            if (oid.Next >= contentInfo.End) return Tlv.None;
            Tlv value = Der.Read(b, oid.Next, contentInfo.End);
            if ((value.Tag & 0xA0) != 0xA0) throw new FormatException("PKCS#12: ContentInfo content is not [0]");
            return value;
        }

        // ContentInfo of type data whose content is an OCTET STRING (primitive or BER-constructed).
        static byte[] ReadContentInfoData(byte[] b, Tlv contentInfo)
        {
            if (ContentType(b, contentInfo) != OidData) throw new FormatException("PKCS#12: the authenticated safe is not of type data");
            Tlv value = Explicit0(b, contentInfo);
            if (value.Tag == -1) return new byte[0];
            return ReadOctetString(b, value.Start, value.End);
        }

        static byte[] ReadOctetString(byte[] b, int start, int end)
        {
            MemoryStream ms = new MemoryStream();
            if (!CollectOctets(b, Der.Read(b, start, end), ms, 0)) throw new FormatException("PKCS#12: OCTET STRING expected");
            return ms.ToArray();
        }

        // The octets of an OCTET STRING that was read: BER may segment any of them, a salt or a MAC as well
        static byte[] Octets(byte[] b, Tlv t) { return ReadOctetString(b, t.At, t.Next); }

        // An OCTET STRING's octets: primitive, or constructed of segments that may be constructed again
        // (BER: BouncyCastle cuts a long one into pieces of 1,000 octets).
        static bool CollectOctets(byte[] b, Tlv t, MemoryStream into, int depth)
        {
            if (t.Tag == 0x04)
            {
                byte[] x = Der.Bytes(b, t);
                into.Write(x, 0, x.Length);
                return true;
            }
            if (t.Tag != 0x24) return false;
            if (depth >= Der.MaxNesting) throw new FormatException("PKCS#12: an OCTET STRING is segmented too deeply");
            for (int p = t.Start; p < t.End; )
            {
                Tlv s = Der.Read(b, p, t.End);
                if (!CollectOctets(b, s, into, depth + 1)) throw new FormatException("PKCS#12: constructed OCTET STRING segment is not an OCTET STRING");
                p = s.Next;
            }
            return true;
        }

        // [0] IMPLICIT OCTET STRING: primitive (0x80), or constructed as Windows writes it (0xA0 holding segments).
        static byte[] ReadImplicitOctets(byte[] b, Tlv t)
        {
            MemoryStream ms = new MemoryStream();
            if (!CollectImplicitOctets(b, t, ms, 0)) throw new FormatException("PKCS#12: encryptedContent expected");
            return ms.ToArray();
        }

        static bool CollectImplicitOctets(byte[] b, Tlv t, MemoryStream into, int depth)
        {
            if (t.Tag == 0x24) return CollectOctets(b, t, into, depth);
            if (t.Tag == 0x80 || t.Tag == 0x04)
            {
                byte[] x = Der.Bytes(b, t);
                into.Write(x, 0, x.Length);
                return true;
            }
            if (t.Tag != 0xA0) return false;
            if (depth >= Der.MaxNesting) throw new FormatException("PKCS#12: the encrypted content is segmented too deeply");
            for (int p = t.Start; p < t.End; )
            {
                Tlv s = Der.Read(b, p, t.End);
                if (!CollectImplicitOctets(b, s, into, depth + 1)) throw new FormatException("PKCS#12: unexpected segment in encryptedContent");
                p = s.Next;
            }
            return true;
        }

        static void ParseSafeContents(byte[] sc, Pwd pwd, Pkcs12Content info)
        {
            Tlv seq = Der.Read(sc, 0, sc.Length);
            if (seq.Tag != 0x30) throw new FormatException("PKCS#12: SafeContents is not a SEQUENCE");
            for (int p = seq.Start; p < seq.End; )
            {
                Tlv bag = Der.Read(sc, p, seq.End); p = bag.Next;
                int q = bag.Start;
                Tlv bagId = Der.Read(sc, q, bag.End); q = bagId.Next;
                string id = Der.ToOid(sc, bagId);
                Tlv value = Der.Read(sc, q, bag.End); q = value.Next;
                if (value.Tag != 0xA0) throw new FormatException("PKCS#12: SafeBag value is not [0]");
                string friendly = null;
                byte[] keyId = null;
                if (q < bag.End)
                {
                    Tlv attrs = Der.Read(sc, q, bag.End);
                    ReadAttributes(sc, attrs, ref friendly, ref keyId);
                }

                if (id == OidCertBag)
                {
                    // CertBag ::= SEQUENCE { certId OID, certValue [0] EXPLICIT }
                    Tlv certBag = Der.Read(sc, value.Start, value.End);
                    int r = certBag.Start;
                    Tlv certId = Der.Read(sc, r, certBag.End); r = certId.Next;
                    string certType = Der.ToOid(sc, certId);
                    if (certType != OidX509Certificate) throw new NotSupportedException("PKCS#12: CertBag type " + certType + " is not supported");
                    Tlv certValue = Der.Read(sc, r, certBag.End);
                    CertificateEntry c = new CertificateEntry();
                    c.Der = ReadOctetString(sc, certValue.Start, certValue.End);
                    c.FriendlyName = friendly;
                    c.LocalKeyId = keyId;
                    info.Certificates.Add(c);
                }
                else if (id == OidPkcs8ShroudedKeyBag)
                {
                    // EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }
                    Tlv epi = Der.Read(sc, value.Start, value.End);
                    int r = epi.Start;
                    Tlv alg = Der.Read(sc, r, epi.End); r = alg.Next;
                    byte[] pkcs8 = DecryptScheme(sc, alg, ReadOctetString(sc, r, epi.End), pwd, 1, info.Schemes);
                    info.Keys.Add(Wrap(ParseRsaKey(pkcs8, friendly, keyId)));
                }
                else if (id == OidKeyBag)
                {
                    info.Keys.Add(Wrap(ParseRsaKey(Der.Bytes(sc, value), friendly, keyId)));
                    info.Schemes.Add("key bag: not encrypted");
                }
                else
                {
                    info.Schemes.Add("skipped bag " + id);
                }
            }
        }

        static void ReadAttributes(byte[] b, Tlv attrs, ref string friendly, ref byte[] keyId)
        {
            for (int p = attrs.Start; p < attrs.End; )
            {
                Tlv attr = Der.Read(b, p, attrs.End); p = attr.Next;
                int q = attr.Start;
                Tlv id = Der.Read(b, q, attr.End); q = id.Next;
                Tlv values = Der.Read(b, q, attr.End);
                Tlv first = (values.Start < values.End) ? Der.Read(b, values.Start, values.End) : Tlv.None;
                string oid = Der.ToOid(b, id);
                if (oid == OidLocalKeyId && (first.Tag == 0x04 || first.Tag == 0x24)) keyId = Octets(b, first);
                else if (oid == OidFriendlyName && first.Tag != -1)
                {
                    byte[] raw = Der.Bytes(b, first);
                    if (first.Tag == 0x1E)
                    {
                        char[] cs = new char[raw.Length / 2];
                        for (int i = 0; i < cs.Length; i++) cs[i] = (char)((raw[2 * i] << 8) | raw[2 * i + 1]);
                        friendly = new string(cs);
                    }
                    else friendly = Encoding.UTF8.GetString(raw);
                }
            }
        }

        static RsaKeyEntry ParseRsaKey(byte[] pkcs8, string friendlyName, byte[] localKeyId)
        {
            Tlv info = Der.Read(pkcs8, 0, pkcs8.Length);
            int p = info.Start;
            p = Der.Read(pkcs8, p, info.End).Next;                        // version
            Tlv algId = Der.Read(pkcs8, p, info.End); p = algId.Next;
            Tlv algOid = Der.Read(pkcs8, algId.Start, algId.End);
            string alg = Der.ToOid(pkcs8, algOid);
            if (alg != OidRsaEncryption) throw new NotSupportedException("PKCS#12: only RSA private keys are supported, found " + alg);
            byte[] rsa = ReadOctetString(pkcs8, p, info.End);               // the key in plain, once more
            try
            {
                RsaKeyEntry k = ParseRsaNumbers(rsa);
                k.Pkcs8 = pkcs8;
                k.FriendlyName = friendlyName;
                k.LocalKeyId = localKeyId;
                return k;
            }
            finally { Array.Clear(rsa, 0, rsa.Length); }
        }

        // rsa: the DER RSAPrivateKey (version, then the eight numbers)
        static RsaKeyEntry ParseRsaNumbers(byte[] rsa)
        {
            Tlv seq = Der.Read(rsa, 0, rsa.Length);
            int q = seq.Start;
            BigInteger version = Big(rsa, ref q, seq.End);                // 0 = two-prime
            bool twoPrime = version == 0;
            Pkcs12.Wipe(ref version);
            if (!twoPrime) throw new NotSupportedException("PKCS#12: multi-prime RSA keys are not supported");
            RsaKeyEntry k = new RsaKeyEntry();
            try
            {
                k.N = Big(rsa, ref q, seq.End);
                k.E = Big(rsa, ref q, seq.End);
                k.D = Big(rsa, ref q, seq.End);
                k.P = Big(rsa, ref q, seq.End);
                k.Q = Big(rsa, ref q, seq.End);
                k.DP = Big(rsa, ref q, seq.End);
                k.DQ = Big(rsa, ref q, seq.End);
                k.InverseQ = Big(rsa, ref q, seq.End);
                return k;
            }
            catch { k.WipeNumbers(); throw; }
        }

        static BigInteger Big(byte[] b, ref int p, int limit)
        {
            Tlv t = Der.Read(b, p, limit);
            p = t.Next;
            if (t.Tag != 0x02) throw new FormatException("DER: INTEGER expected");
            return Der.ToBigInteger(b, t);
        }

        static BigInteger LittleEndian(byte[] b, int start, int len)
        {
            byte[] le = new byte[len + 1];
            try
            {
                Array.Copy(b, start, le, 0, len);
                return new BigInteger(le);
            }
            finally { Array.Clear(le, 0, le.Length); }        // bytes of a number of the key
        }

        static byte[] Attributes(byte[] keyId, string friendlyName)
        {
            List<byte[]> attrs = new List<byte[]>();
            if (!string.IsNullOrEmpty(friendlyName)) attrs.Add(Der.Seq(Der.Oid(OidFriendlyName), Der.Set(Der.BmpString(friendlyName))));
            if (keyId != null) attrs.Add(Der.Seq(Der.Oid(OidLocalKeyId), Der.Set(Der.OctetString(keyId))));
            return Der.Set(attrs.ToArray());
        }

        static byte[] Pbes2(string cipherOid, byte[] salt, int iterations, int keyLength, string prfOid, byte[] iv)
        {
            return Der.Seq(
                Der.Oid(OidPbes2),
                Der.Seq(
                    Der.Seq(Der.Oid(OidPbkdf2), Der.Seq(Der.OctetString(salt), Der.Integer(iterations), Der.Integer(keyLength), Der.Seq(Der.Oid(prfOid)))),
                    Der.Seq(Der.Oid(cipherOid), Der.OctetString(iv))));
        }

        // ---- encryption -------------------------------------------------------------------------------

        static byte[] DecryptScheme(byte[] b, Tlv algId, byte[] cipher, Pwd pwd, int kdfId, List<string> schemes)
        {
            int p = algId.Start;
            Tlv algOid = Der.Read(b, p, algId.End); p = algOid.Next;
            Tlv prm = (p < algId.End) ? Der.Read(b, p, algId.End) : new Tlv();
            string alg = Der.ToOid(b, algOid);

            if (alg == OidPbes2)
            {
                if (prm.Tag != 0x30) throw new FormatException("PKCS#12: PBES2 parameters are missing");
                int q = prm.Start;
                Tlv kdf = Der.Read(b, q, prm.End); q = kdf.Next;              // AlgorithmIdentifier
                Tlv enc = Der.Read(b, q, prm.End);                            // AlgorithmIdentifier
                int kp = kdf.Start;
                Tlv kdfOid = Der.Read(b, kp, kdf.End); kp = kdfOid.Next;
                string kdfName = Der.ToOid(b, kdfOid);
                if (kdfName != OidPbkdf2) throw new NotSupportedException("PKCS#12: PBES2 KDF " + kdfName + " is not supported (only PBKDF2)");
                Tlv kdfPrm = Der.Read(b, kp, kdf.End);
                int pp = kdfPrm.Start;
                Tlv salt = Der.Read(b, pp, kdfPrm.End); pp = salt.Next;
                Tlv iters = Der.Read(b, pp, kdfPrm.End); pp = iters.Next;
                int iterations = Der.ToInt32(b, iters);
                int keyLength = -1;
                string prf = OidHmacWithSha1;
                while (pp < kdfPrm.End)
                {
                    Tlv extra = Der.Read(b, pp, kdfPrm.End); pp = extra.Next;
                    if (extra.Tag == 0x02) keyLength = Der.ToInt32(b, extra);
                    else if (extra.Tag == 0x30) prf = Der.ToOid(b, Der.Read(b, extra.Start, extra.End));
                }
                int sp = enc.Start;
                Tlv encOid = Der.Read(b, sp, enc.End); sp = encOid.Next;
                string scheme = Der.ToOid(b, encOid);
                byte[] iv = (sp < enc.End) ? ReadOctetString(b, sp, enc.End) : new byte[0];
                SymmetricAlgorithm sa;
                switch (scheme)
                {
                    case OidAes128Cbc: sa = NewAes(); if (keyLength < 0) keyLength = 16; break;
                    case OidAes192Cbc: sa = NewAes(); if (keyLength < 0) keyLength = 24; break;
                    case OidAes256Cbc: sa = NewAes(); if (keyLength < 0) keyLength = 32; break;
                    case OidDesEde3Cbc: sa = TripleDES.Create(); if (keyLength < 0) keyLength = 24; break;
                    default: throw new NotSupportedException("PKCS#12: PBES2 cipher " + scheme + " is not supported");
                }
                schemes.Add("PBES2 " + CipherName(scheme) + " + PBKDF2-HMAC-" + HashName(prf) + ", " + iterations + " iterations");
                byte[] key = Pbkdf2(pwd.Utf8, Octets(b, salt), iterations, keyLength, prf);
                try { return Transform(sa, key, iv, cipher, false); }
                finally { Array.Clear(key, 0, key.Length); Array.Clear(iv, 0, iv.Length); }
            }

            // PKCS#12 PBE with SHA-1: parameters = SEQUENCE { salt OCTET STRING, iterations INTEGER }
            if (prm.Tag != 0x30) throw new FormatException("PKCS#12: PBE parameters are missing");
            int s2 = prm.Start;
            Tlv salt2 = Der.Read(b, s2, prm.End); s2 = salt2.Next;
            int iterations2 = 1;
            if (s2 < prm.End) iterations2 = Der.ToInt32(b, Der.Read(b, s2, prm.End));
            byte[] bmp = pwd.Bmp;                                         // the password's bytes: Pwd zeroes them
            byte[] saltBytes = Octets(b, salt2);
            schemes.Add(PbeName(alg) + " (PKCS#12 KDF, SHA-1), " + iterations2 + " iterations");

            if (alg == OidPbeShaRc4128 || alg == OidPbeShaRc440)
            {
                int n = alg == OidPbeShaRc440 ? 5 : 16;
                byte[] rk = Pkcs12Kdf("SHA1", bmp, saltBytes, iterations2, kdfId, n);
                try { return Rc4(rk, cipher); }
                finally { Array.Clear(rk, 0, rk.Length); }
            }
            if (alg == OidPbeShaRc2128 || alg == OidPbeShaRc240)
            {
                bool small = alg == OidPbeShaRc240;
                byte[] rk = Pkcs12Kdf("SHA1", bmp, saltBytes, iterations2, kdfId, small ? 5 : 16);
                byte[] riv = Pkcs12Kdf("SHA1", bmp, saltBytes, iterations2, 2, 8);
                byte[] padded = null;
                try
                {
                    padded = new Rc2(rk, small ? 40 : 128).DecryptCbc(cipher, riv);
                    int pad = padded[padded.Length - 1] & 0xFF;
                    bool ok = pad >= 1 && pad <= 8 && pad <= padded.Length;
                    for (int i = padded.Length - pad; ok && i < padded.Length; i++) ok = (padded[i] & 0xFF) == pad;
                    if (!ok) throw new CryptographicException("PKCS#12: decryption failed (wrong password or damaged keystore).");
                    return Der.Bytes(padded, 0, padded.Length - pad);
                }
                finally
                {
                    if (padded != null) Array.Clear(padded, 0, padded.Length);   // the plain, before the padding was cut
                    Array.Clear(rk, 0, rk.Length); Array.Clear(riv, 0, riv.Length);
                }
            }
            SymmetricAlgorithm legacy;
            int keyBytes;
            if (alg == OidPbeSha3Des) { legacy = TripleDES.Create(); keyBytes = 24; }
            else if (alg == OidPbeSha2Des) { legacy = TripleDES.Create(); keyBytes = 16; }
            else throw new NotSupportedException("PKCS#12: PBE scheme " + alg + " is not supported");
            byte[] key2a = Pkcs12Kdf("SHA1", bmp, saltBytes, iterations2, kdfId, keyBytes);
            byte[] key2 = key2a;
            byte[] iv2 = null;
            try
            {
                iv2 = Pkcs12Kdf("SHA1", bmp, saltBytes, iterations2, 2, 8);
                if (keyBytes == 16) key2 = Der.Concat(key2, Der.Bytes(key2, 0, 8));      // two-key 3DES
                return Transform(legacy, key2, iv2, cipher, false);
            }
            finally
            {
                if (key2 != key2a) Array.Clear(key2, 0, key2.Length);
                Array.Clear(key2a, 0, key2a.Length);
                if (iv2 != null) Array.Clear(iv2, 0, iv2.Length);
            }
        }

        static bool VerifyMac(byte[] pfx, Tlv macData, byte[] content, Pwd pwd, List<string> schemes)
        {
            int p = macData.Start;
            Tlv digestInfo = Der.Read(pfx, p, macData.End); p = digestInfo.Next;
            Tlv macSalt = Der.Read(pfx, p, macData.End); p = macSalt.Next;
            int iterations = 1;
            if (p < macData.End) iterations = Der.ToInt32(pfx, Der.Read(pfx, p, macData.End));
            int q = digestInfo.Start;
            Tlv algId = Der.Read(pfx, q, digestInfo.End); q = algId.Next;
            Tlv digest = Der.Read(pfx, q, digestInfo.End);
            string hash = MacHash(Der.ToOid(pfx, Der.Read(pfx, algId.Start, algId.End)));
            schemes.Add("MAC HMAC-" + hash + ", " + iterations + " iterations");
            int size = HashSize(hash);
            byte[] key = Pkcs12Kdf(hash, pwd.Bmp, Octets(pfx, macSalt), iterations, 3, size);
            try
            {
                byte[] computed = Hmac(hash, key, content);
                byte[] expected = Octets(pfx, digest);
                if (expected.Length != computed.Length) return false;
                int diff = 0;
                for (int i = 0; i < computed.Length; i++) diff |= computed[i] ^ expected[i];
                return diff == 0;
            }
            finally { Array.Clear(key, 0, key.Length); }
        }

        static byte[] Transform(SymmetricAlgorithm sa, byte[] key, byte[] iv, byte[] data, bool encrypt)
        {
            using (sa)
            {
                sa.Mode = CipherMode.CBC;
                sa.Padding = PaddingMode.PKCS7;
                sa.Key = key;
                if (iv.Length > 0) sa.IV = iv;
                using (ICryptoTransform t = encrypt ? sa.CreateEncryptor() : sa.CreateDecryptor())
                {
                    try { return t.TransformFinalBlock(data, 0, data.Length); }
                    catch (CryptographicException ex)
                    {
                        if (encrypt) throw;
                        throw new CryptographicException("PKCS#12: decryption failed (wrong password or damaged keystore).", ex);
                    }
                }
            }
        }

        // RFC 8018 5.2
        static byte[] Pbkdf2(byte[] password, byte[] salt, int iterations, int keyLength, string prfOid)
        {
            string hash = PrfHash(prfOid);
            if (UseFastKdf && FastKdf.Ready && prfOid == OidHmacWithSha256) return FastKdf.Pbkdf2HmacSha256(password, salt, iterations, keyLength);
            using (IHmac hmac = NewHmac(hash, password))
            {
                int hLen = hmac.Size;
                byte[] result = new byte[keyLength];
                byte[] block = new byte[salt.Length + 4];
                Array.Copy(salt, block, salt.Length);
                byte[] u = new byte[hLen], t = new byte[hLen];
                int done = 0;
                for (int i = 1; done < keyLength; i++)
                {
                    block[salt.Length] = (byte)(i >> 24);
                    block[salt.Length + 1] = (byte)(i >> 16);
                    block[salt.Length + 2] = (byte)(i >> 8);
                    block[salt.Length + 3] = (byte)i;
                    u = hmac.ComputeHash(block);
                    Array.Copy(u, t, hLen);
                    for (int j = 1; j < iterations; j++)
                    {
                        u = hmac.ComputeHash(u);
                        for (int k = 0; k < hLen; k++) t[k] ^= u[k];
                    }
                    int n = Math.Min(hLen, keyLength - done);
                    Array.Copy(t, 0, result, done, n);
                    done += n;
                }
                Array.Clear(u, 0, u.Length);
                Array.Clear(t, 0, t.Length);
                return result;
            }
        }

        // RFC 7292 appendix B.2: the PKCS#12 KDF (MAC keys and the legacy PBE schemes). id: 1 = encryption
        // key, 2 = IV, 3 = MAC key. The iteration is an iterated hash, A = H(A), not H(A || I).
        static byte[] Pkcs12Kdf(string hashName, byte[] passwordBmp, byte[] salt, int iterations, int id, int needed)
        {
            int u, v;
            using (HashAlgorithm probe = NewHash(hashName)) { u = probe.HashSize / 8; }
            v = u > 32 ? 128 : 64;
            // S and P are the salt and the password, each repeated up to a whole number of v-byte blocks.
            int sLen = salt.Length == 0 ? 0 : v * ((salt.Length + v - 1) / v);
            int pLen = passwordBmp.Length == 0 ? 0 : v * ((passwordBmp.Length + v - 1) / v);
            int iLen = sLen + pLen;
            byte[] d = new byte[v];
            for (int i = 0; i < v; i++) d[i] = (byte)id;
            byte[] bigI = new byte[iLen];
            for (int i = 0; i < sLen; i += salt.Length) Array.Copy(salt, 0, bigI, i, Math.Min(salt.Length, sLen - i));
            for (int i = 0; i < pLen; i += passwordBmp.Length) Array.Copy(passwordBmp, 0, bigI, sLen + i, Math.Min(passwordBmp.Length, pLen - i));
            byte[] result = new byte[needed];
            byte[] a = new byte[u], b = new byte[v];
            int done = 0;
            bool fast = UseFastKdf && FastKdf.Ready && (hashName == "SHA1" || hashName == "SHA256");
            try
            {
            using (HashAlgorithm h = fast ? null : NewHash(hashName))
            {
                while (done < needed)
                {
                    if (fast)
                    {
                        // D || I: the password's bytes, repeated, are in it
                        byte[] first = new byte[v + iLen];
                        try
                        {
                            Array.Copy(d, 0, first, 0, v);
                            Array.Copy(bigI, 0, first, v, iLen);
                            Array.Copy(hashName == "SHA1" ? FastKdf.Sha1Chain(first, iterations) : FastKdf.Sha256Chain(first, iterations), a, u);
                        }
                        finally { Array.Clear(first, 0, first.Length); }
                    }
                    else
                    {
                        h.Initialize();
                        h.TransformBlock(d, 0, v, d, 0);
                        h.TransformFinalBlock(bigI, 0, iLen);
                        Array.Copy(h.Hash, a, u);
                        for (int r = 1; r < iterations; r++)
                        {
                            h.Initialize();
                            h.TransformFinalBlock(a, 0, u);
                            Array.Copy(h.Hash, a, u);
                        }
                    }
                    int n = Math.Min(u, needed - done);
                    Array.Copy(a, 0, result, done, n);
                    done += n;
                    if (done >= needed) break;
                    for (int i = 0; i < v; i++) b[i] = a[i % u];
                    for (int j = 0; j < iLen / v; j++)
                    {
                        int off = j * v;
                        int carry = 1;
                        for (int k = v - 1; k >= 0; k--)
                        {
                            int x = (bigI[off + k] & 0xFF) + (b[k] & 0xFF) + carry;
                            bigI[off + k] = (byte)(x & 0xFF);
                            carry = x >> 8;
                        }
                    }
                }
            }
            return result;
            }
            finally
            {
                // bigI carries the password's bytes (repeated); a and b are derived from them
                Array.Clear(a, 0, a.Length);
                Array.Clear(b, 0, b.Length);
                Array.Clear(bigI, 0, bigI.Length);
            }
        }

        static byte[] Hmac(string hashName, byte[] key, byte[] data)
        {
            using (IHmac h = NewHmac(hashName, key)) return h.ComputeHash(data);
        }

        static IHmac NewHmac(string hashName, byte[] key)
        {
            if (!UseManagedSymmetric)
            {
                if (hashName == "SHA1") return new FastHmac(new HMACSHA1(key));
                if (hashName == "SHA256") return new FastHmac(new HMACSHA256(key));
                if (hashName == "SHA384") return new FastHmac(new HMACSHA384(key));
                if (hashName == "SHA512") return new FastHmac(new HMACSHA512(key));
            }
            return new SlowHmac(hashName, key);
        }

        static SymmetricAlgorithm NewAes()
        {
            if (UseManagedSymmetric) return new AesManaged();
            return Aes.Create();
        }

        internal static HashAlgorithm NewHash(string hashName)
        {
            if (UseManagedSymmetric)
            {
                if (hashName == "SHA1") return new SHA1Managed();
                if (hashName == "SHA256") return new SHA256Managed();
                if (hashName == "SHA384") return new SHA384Managed();
                if (hashName == "SHA512") return new SHA512Managed();
            }
            if (hashName == "SHA1") return new SHA1CryptoServiceProvider();
            if (hashName == "SHA256") return new SHA256CryptoServiceProvider();
            if (hashName == "SHA384") return new SHA384CryptoServiceProvider();
            if (hashName == "SHA512") return new SHA512CryptoServiceProvider();
            throw new NotSupportedException("PKCS#12: digest " + hashName + " is not available");
        }

        static int HashSize(string hashName)
        {
            using (HashAlgorithm h = NewHash(hashName)) return h.HashSize / 8;
        }

        static byte[] Rc4(byte[] key, byte[] data)
        {
            byte[] s = new byte[256];
            for (int i = 0; i < 256; i++) s[i] = (byte)i;
            for (int i = 0, j = 0; i < 256; i++)
            {
                j = (j + s[i] + key[i % key.Length]) & 0xFF;
                byte t = s[i]; s[i] = s[j]; s[j] = t;
            }
            byte[] o = new byte[data.Length];
            for (int i = 0, j = 0, k = 0; k < data.Length; k++)
            {
                i = (i + 1) & 0xFF;
                j = (j + s[i]) & 0xFF;
                byte t = s[i]; s[i] = s[j]; s[j] = t;
                o[k] = (byte)(data[k] ^ s[(s[i] + s[j]) & 0xFF]);
            }
            return o;
        }

        static byte[] Random(int n)
        {
            byte[] b = new byte[n];
            using (RandomNumberGenerator r = new RNGCryptoServiceProvider()) r.GetBytes(b);
            return b;
        }

        /// <summary>A keystore password as the two byte strings the PKCS#12 derivations take: UTF-8 (the
        /// PBKDF2 schemes) and BMPString, UTF-16 big-endian with two zero bytes (the MAC and the old
        /// schemes). Made from a String or from a SecureString - in which case the text never becomes a
        /// managed String - and zeroed by Clear(), which every reader and builder calls when it is done.
        /// Not a managed String: those cannot be wiped.</summary>
        internal sealed class Pwd : IDisposable
        {
            public byte[] Utf8;
            public byte[] Bmp;

            Pwd(byte[] utf8, byte[] bmp) { Utf8 = utf8; Bmp = bmp; }

            public static Pwd FromString(string password)
            {
                if (string.IsNullOrEmpty(password)) return new Pwd(new byte[0], new byte[2]);
                char[] chars = password.ToCharArray();
                try { return FromChars(chars); } finally { Array.Clear(chars, 0, chars.Length); }
            }

            public static Pwd FromSecureString(SecureString password)
            {
                if (password == null || password.Length == 0) return new Pwd(new byte[0], new byte[2]);
                IntPtr bstr = Marshal.SecureStringToBSTR(password);
                try
                {
                    char[] chars = new char[password.Length];
                    Marshal.Copy(bstr, chars, 0, chars.Length);
                    try { return FromChars(chars); } finally { Array.Clear(chars, 0, chars.Length); }
                }
                finally { Marshal.ZeroFreeBSTR(bstr); }
            }

            static Pwd FromChars(char[] chars)
            {
                int n = chars.Length;
                byte[] bmp = new byte[2 * n + 2];
                for (int i = 0; i < n; i++) { bmp[2 * i] = (byte)(chars[i] >> 8); bmp[2 * i + 1] = (byte)(chars[i] & 0xFF); }
                return new Pwd(Encoding.UTF8.GetBytes(chars, 0, n), bmp);
            }

            public void Clear()
            {
                if (Utf8 != null) Array.Clear(Utf8, 0, Utf8.Length);
                if (Bmp != null) Array.Clear(Bmp, 0, Bmp.Length);
                Utf8 = null; Bmp = null;
            }

            public void Dispose() { Clear(); }
        }

        // ---- names -------------------------------------------------------------------------------

        static string HashName(string oid)
        {
            if (oid == OidSha1 || oid == OidHmacWithSha1) return "SHA1";
            if (oid == OidSha224 || oid == OidHmacWithSha224) return "SHA224";
            if (oid == OidSha256 || oid == OidHmacWithSha256) return "SHA256";
            if (oid == OidSha384 || oid == OidHmacWithSha384) return "SHA384";
            if (oid == OidSha512 || oid == OidHmacWithSha512) return "SHA512";
            return oid;
        }

        static string PrfHash(string oid)
        {
            string h = HashName(oid);
            if (h == oid) throw new NotSupportedException("PKCS#12: PBKDF2 PRF " + oid + " is not supported");
            return h;
        }

        static string MacHash(string oid)
        {
            string h = HashName(oid);
            if (h == oid) throw new NotSupportedException("PKCS#12: MAC algorithm " + oid + " is not supported");
            return h;
        }

        static string CipherName(string oid)
        {
            if (oid == OidAes128Cbc) return "AES-128-CBC";
            if (oid == OidAes192Cbc) return "AES-192-CBC";
            if (oid == OidAes256Cbc) return "AES-256-CBC";
            if (oid == OidDesEde3Cbc) return "3DES-CBC";
            return oid;
        }

        static string PbeName(string oid)
        {
            if (oid == OidPbeShaRc4128) return "RC4-128";
            if (oid == OidPbeShaRc440) return "RC4-40";
            if (oid == OidPbeSha3Des) return "3DES-CBC";
            if (oid == OidPbeSha2Des) return "2DES-CBC";
            if (oid == OidPbeShaRc2128) return "RC2-128-CBC";
            if (oid == OidPbeShaRc240) return "RC2-40-CBC";
            return oid;
        }
    }
}
