<#
.SYNOPSIS
    Compiles (once) and returns the P/Invoke helper type used for native AD CS key recovery.
.DESCRIPTION
    Replaces the certutil CLI with documented Windows APIs:

      * certutil -GetKey      -> ICertAdmin2::GetArchivedKey (COM, in Get-AdcsArchivedKey)
      * certutil -RecoverKey  -> CryptMsgOpenToDecode / CryptMsgGetParam + CryptDecryptMessage
                                 (crypt32.dll); the decrypted key blob then becomes a keystore in the
                                 module's managed code (Restore-AdcsArchivedKey, Private/ManagedPkcs12.cs)
                                 - no CAPI key import, no key container
      * CryptDecryptMessage looks the KRA certificate up in a certificate store. Given the operator's
        "My" store it opens that store for every key; Restore-AdcsArchivedKey hands it a store in
        memory that holds the KRA certificates only (Get-PkiKraDecryptStore): one per session.
      * certutil -dump (serial) -> X509Certificate2.SerialNumber

    The archived key is stored as an encrypted PKCS #7 wrapped in a signed PKCS #7
    (see ICertAdmin2::GetArchivedKey remarks). Recovery therefore decodes the outer signed
    message (CMSG_CONTENT_PARAM = inner enveloped PKCS #7) and decrypts the enveloped message
    with the KRA private key found in the CurrentUser/LocalMachine "My" store.
#>
function Get-PkiMigrationNative {
    [CmdletBinding()]
    [OutputType([type])]
    param()

    if (-not ('PkiMigration.Native' -as [type])) {
        try {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace PkiMigration
{
    public static class Native
    {
        // wincrypt.h
        const int X509_ASN_ENCODING = 0x1;
        const int PKCS_7_ASN_ENCODING = 0x10000;
        const int CMSG_CONTENT_PARAM = 2;
        const int CMSG_CERT_COUNT_PARAM = 11;
        const int CMSG_CERT_PARAM = 12;
        const int CERT_STORE_PROV_SYSTEM_W = 10;
        const int CERT_SYSTEM_STORE_LOCAL_MACHINE = 0x00020000;
        const int CERT_STORE_PROV_MEMORY = 2;
        const int CERT_STORE_ADD_ALWAYS = 4;
        const int CERT_KEY_PROV_INFO_PROP_ID = 2;

        [StructLayout(LayoutKind.Sequential)]
        struct CRYPT_DECRYPT_MESSAGE_PARA
        {
            public int cbSize;
            public int dwMsgAndCertEncodingType;
            public int cCertStore;
            public IntPtr rghCertStore;
            public int dwFlags;
        }

        [DllImport("crypt32.dll", SetLastError = true)]
        static extern IntPtr CryptMsgOpenToDecode(int dwMsgEncodingType, int dwFlags, int dwMsgType, IntPtr hCryptProv, IntPtr pRecipientInfo, IntPtr pStreamInfo);
        [DllImport("crypt32.dll", SetLastError = true)]
        static extern bool CryptMsgUpdate(IntPtr hCryptMsg, byte[] pbData, int cbData, bool fFinal);
        [DllImport("crypt32.dll", SetLastError = true)]
        static extern bool CryptMsgGetParam(IntPtr hCryptMsg, int dwParamType, int dwIndex, IntPtr pvData, ref int pcbData);
        [DllImport("crypt32.dll", SetLastError = true)]
        static extern bool CryptMsgClose(IntPtr hCryptMsg);
        [DllImport("crypt32.dll", SetLastError = true)]
        internal static extern bool CertCloseStore(IntPtr hCertStore, int dwFlags);
        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr CertOpenSystemStore(IntPtr hProv, string szSubsystemProtocol);
        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr CertOpenStore(IntPtr lpszStoreProvider, int dwEncodingType, IntPtr hCryptProv, int dwFlags, string pvPara);
        [DllImport("crypt32.dll", SetLastError = true)]
        static extern bool CertAddCertificateContextToStore(IntPtr hCertStore, IntPtr pCertContext, int dwAddDisposition, out IntPtr ppStoreContext);
        [DllImport("crypt32.dll", SetLastError = true)]
        static extern bool CertFreeCertificateContext(IntPtr pCertContext);
        [DllImport("crypt32.dll", SetLastError = true)]
        static extern bool CertGetCertificateContextProperty(IntPtr pCertContext, int dwPropId, IntPtr pvData, ref int pcbData);
        [DllImport("crypt32.dll", SetLastError = true)]
        static extern bool CertSetCertificateContextProperty(IntPtr pCertContext, int dwPropId, int dwFlags, IntPtr pvData);
        [DllImport("crypt32.dll", SetLastError = true)]
        static extern bool CryptDecryptMessage(ref CRYPT_DECRYPT_MESSAGE_PARA pDecryptPara, byte[] pbEncryptedBlob, int cbEncryptedBlob, byte[] pbDecrypted, ref int pcbDecrypted, IntPtr ppXchgCert);

        static IntPtr OpenMessage(byte[] der)
        {
            IntPtr h = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (h == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            if (!CryptMsgUpdate(h, der, der.Length, true))
            {
                int err = Marshal.GetLastWin32Error();
                CryptMsgClose(h);
                throw new System.ComponentModel.Win32Exception(err);
            }
            return h;
        }

        public static byte[] MsgParam(byte[] der, int type, int index)
        {
            IntPtr h = OpenMessage(der);
            try
            {
                int size = 0;
                CryptMsgGetParam(h, type, index, IntPtr.Zero, ref size);
                if (size == 0) return null;
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    if (!CryptMsgGetParam(h, type, index, buf, ref size)) return null;
                    byte[] outBytes = new byte[size];
                    Marshal.Copy(buf, outBytes, 0, size);
                    return outBytes;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            finally { CryptMsgClose(h); }
        }

        // Inner content of the signed PKCS #7 = the enveloped (encrypted) PKCS #7.
        public static byte[] InnerEnveloped(byte[] der) { return MsgParam(der, CMSG_CONTENT_PARAM, 0); }
        public static int CertCount(byte[] der)
        {
            byte[] b = MsgParam(der, CMSG_CERT_COUNT_PARAM, 0);
            return b == null ? 0 : BitConverter.ToInt32(b, 0);
        }
        public static byte[] Cert(byte[] der, int index) { return MsgParam(der, CMSG_CERT_PARAM, index); }

        static IntPtr OpenMyStore(bool machineKeys)
        {
            IntPtr h;
            string location;
            if (machineKeys)
            {
                h = CertOpenStore((IntPtr)CERT_STORE_PROV_SYSTEM_W, 0, IntPtr.Zero, CERT_SYSTEM_STORE_LOCAL_MACHINE, "My");
                location = "LocalMachine";
            }
            else
            {
                h = CertOpenSystemStore(IntPtr.Zero, "My");
                location = "CurrentUser";
            }
            if (h == IntPtr.Zero)
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Could not open the " + location + "\\My certificate store.");
            return h;
        }

        // Decrypts an enveloped PKCS #7 against one certificate store: the KRA private key is found through the
        // KRA certificate in it.
        static byte[] DecryptWithStore(byte[] enveloped, IntPtr store)
        {
            IntPtr storeArray = Marshal.AllocHGlobal(IntPtr.Size);
            Marshal.WriteIntPtr(storeArray, store);
            try
            {
                CRYPT_DECRYPT_MESSAGE_PARA para = new CRYPT_DECRYPT_MESSAGE_PARA();
                para.cbSize = Marshal.SizeOf(para);
                para.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
                para.cCertStore = 1;
                para.rghCertStore = storeArray;
                para.dwFlags = 0;

                int size = 0;
                CryptDecryptMessage(ref para, enveloped, enveloped.Length, null, ref size, IntPtr.Zero);
                if (size == 0) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                byte[] buffer = new byte[size];
                if (!CryptDecryptMessage(ref para, enveloped, enveloped.Length, buffer, ref size, IntPtr.Zero))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                byte[] result = new byte[size];
                Array.Copy(buffer, result, size);
                Array.Clear(buffer, 0, buffer.Length);
                return result;
            }
            finally
            {
                Marshal.FreeHGlobal(storeArray);
            }
        }

        // Decrypts an enveloped PKCS #7 using the KRA private key found in the CurrentUser/LocalMachine "My" store.
        // That store is opened for this one call and closed again: for a single key. (A run that recovers many keys
        // opens the operator's store every time - 118 ms a key with a thousand certificates in it, measured in the
        // lab on 2026-11-27 - so Restore-AdcsArchivedKey keeps the KRA certificates in a store in memory instead:
        // OpenCertificateMemoryStore, DecryptEnvelopedIn.)
        public static byte[] DecryptEnveloped(byte[] enveloped, bool machineKeys)
        {
            IntPtr store = OpenMyStore(machineKeys);
            try { return DecryptWithStore(enveloped, store); }
            finally { CertCloseStore(store, 0); }
        }

        // A certificate store in memory: a copy of each given certificate context, the link to its private key
        // included (CERT_KEY_PROV_INFO_PROP_ID). CryptDecryptMessage finds the KRA certificate there - a few
        // certificates instead of the operator's whole store. The private keys are not in it: Windows acquires a
        // KRA private key for each decryption as it does against the operator's store.
        public static IntPtr OpenCertificateMemoryStore(IntPtr[] contexts)
        {
            IntPtr store = CertOpenStore((IntPtr)CERT_STORE_PROV_MEMORY, 0, IntPtr.Zero, 0, null);
            if (store == IntPtr.Zero)
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                foreach (IntPtr context in contexts)
                {
                    IntPtr copy;
                    if (!CertAddCertificateContextToStore(store, context, CERT_STORE_ADD_ALWAYS, out copy))
                        throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                    try
                    {
                        int size = 0;
                        if (!CertGetCertificateContextProperty(copy, CERT_KEY_PROV_INFO_PROP_ID, IntPtr.Zero, ref size))
                        {
                            // (the copy did not get the link to the private key: take it over from the original)
                            size = 0;
                            if (!CertGetCertificateContextProperty(context, CERT_KEY_PROV_INFO_PROP_ID, IntPtr.Zero, ref size))
                                continue;
                            IntPtr info = Marshal.AllocHGlobal(size);
                            try
                            {
                                if (!CertGetCertificateContextProperty(context, CERT_KEY_PROV_INFO_PROP_ID, info, ref size))
                                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                                if (!CertSetCertificateContextProperty(copy, CERT_KEY_PROV_INFO_PROP_ID, 0, info))
                                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                            }
                            finally { Marshal.FreeHGlobal(info); }
                        }
                    }
                    finally { CertFreeCertificateContext(copy); }
                }
                return store;
            }
            catch
            {
                CertCloseStore(store, 0);
                throw;
            }
        }

        // Decrypts against a store in memory the caller opened (OpenCertificateMemoryStore) and closes
        // (CertStoreHandle): once for many keys.
        public static byte[] DecryptEnvelopedIn(byte[] enveloped, IntPtr store) { return DecryptWithStore(enveloped, store); }

        // Only for the lab's test material (New-AdcsArchivedCertificate): binds a certificate to the key
        // container certreq made for its request, and exports a PKCS#12. A migrated key never goes this way:
        // Restore-AdcsArchivedKey builds its keystore in managed code around the decrypted key blob.
        public static byte[] BuildPfxFromContainer(byte[] certDer, string containerName, int providerType, bool machineKeys, string password)
        {
            System.Security.Cryptography.CspParameters csp = new System.Security.Cryptography.CspParameters(providerType, null, containerName);
            if (machineKeys) csp.Flags = System.Security.Cryptography.CspProviderFlags.UseMachineKeyStore;
            csp.Flags |= System.Security.Cryptography.CspProviderFlags.UseExistingKey;
            System.Security.Cryptography.RSACryptoServiceProvider rsa = new System.Security.Cryptography.RSACryptoServiceProvider(csp);
            System.Security.Cryptography.X509Certificates.X509Certificate2 cert = new System.Security.Cryptography.X509Certificates.X509Certificate2(certDer);
            cert.PrivateKey = rsa;
            return cert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx, password);
        }
    }

    // The handle of a store in memory (Native.OpenCertificateMemoryStore). A SafeHandle: the store is closed when
    // the module lets go of the handle - when the runspace that recovered keys with it goes away -, never while
    // it is held.
    public sealed class CertStoreHandle : Microsoft.Win32.SafeHandles.SafeHandleZeroOrMinusOneIsInvalid
    {
        CertStoreHandle() : base(true) { }
        public CertStoreHandle(IntPtr existing) : base(true) { SetHandle(existing); }
        protected override bool ReleaseHandle() { return Native.CertCloseStore(handle, 0); }
    }
}
'@
        } catch { }
    }
    if (-not ('PkiMigration.Native' -as [type])) {
        throw 'Could not compile the PkiMigration.Native CryptoAPI helper (Add-Type failed).'
    }
    return [PkiMigration.Native]
}
