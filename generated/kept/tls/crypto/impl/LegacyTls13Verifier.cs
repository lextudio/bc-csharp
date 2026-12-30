using System;
using System.IO;

namespace Org.BouncyCastle.Tls.Crypto.Impl
{
    partial class LegacyTls13Verifier
    {

        private class TlsStreamVerifierImpl
            : TlsStreamVerifier
        {
            private readonly Tls13Verifier tls13Verifier;
            private readonly byte[] m_signature;

            internal TlsStreamVerifierImpl(Tls13Verifier tls13Verifier, byte[] signature)
            {
                this.tls13Verifier = tls13Verifier;
                m_signature = signature;
            }

            public Stream Stream => tls13Verifier.Stream;

            public bool IsVerified() => tls13Verifier.VerifySignature(m_signature);
        }
    }
}
