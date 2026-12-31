using System;
using System.Collections.Generic;

using NUnit.Framework;

using Org.BouncyCastle.Tls.Crypto;

namespace Org.BouncyCastle.Tls.Tests
{
    internal class MockRawKeysTlsClient
        : DefaultTlsClient
    {
        private readonly short m_serverCertType;
        private readonly short m_clientCertType;
        private readonly short[] m_offerServerCertTypes;
        private readonly short[] m_offerClientCertTypes;
        private readonly ProtocolVersion m_tlsVersion;

        internal MockRawKeysTlsClient(ITlsCrypto crypto, short serverCertType, short clientCertType,
            short[] offerServerCertTypes, short[] offerClientCertTypes, ProtocolVersion tlsVersion)
            : base(crypto)
        {
            m_serverCertType = serverCertType;
            m_clientCertType = clientCertType;
            m_offerServerCertTypes = offerServerCertTypes;
            m_offerClientCertTypes = offerClientCertTypes;
            m_tlsVersion = tlsVersion;

            // The DTLS tests run their handshakes over a lossy transport, so resend quickly
            HandshakeResendTimeMillis = tlsVersion.IsDtls ? 100 : 1000;
        }

        internal int HandshakeResendTimeMillis { get; set; }

        public override int GetHandshakeResendTimeMillis() => HandshakeResendTimeMillis;

        protected override ProtocolVersion[] GetSupportedVersions()
        {
            return new ProtocolVersion[]{ m_tlsVersion };
        }

        protected override int[] SupportedCipherSuites {
        	get {
	            return TlsUtilities.IsTlsV13(m_tlsVersion)
	                ?   new int[]{ CipherSuite.TlsAes128GcmSha256 }
	                :   new int[]{ CipherSuite.TlsEcdheEcdsaWithAes128GcmSha256 };
	        }
        }

        protected override short[] AllowedClientCertificateTypes => m_offerClientCertTypes;

        protected override short[] AllowedServerCertificateTypes => m_offerServerCertTypes;

        protected override CertificateStatusRequest CertificateStatusRequest {
        	get {
	            return m_serverCertType == CertificateType.RawPublicKey ? null : base.CertificateStatusRequest;
	        }
        }

        protected override IList<CertificateStatusRequestItemV2> MultiCertStatusRequest {
        	get {
	            return m_serverCertType == CertificateType.RawPublicKey ? null : base.MultiCertStatusRequest;
	        }
        }

        public override ITlsAuthentication Authentication {
        	get {
	            return new MyTlsAuthentication(this);
	        }
        }

        internal class MyTlsAuthentication
            : ITlsAuthentication
        {
            private readonly MockRawKeysTlsClient m_outer;
            private ITlsCredentialedSigner m_credentials;

            internal MyTlsAuthentication(MockRawKeysTlsClient outer)
            {
                m_outer = outer;
            }

            public void NotifyServerCertificate(ITlsServerCertificate serverCertificate)
            {
                Assert.AreEqual(m_outer.m_serverCertType, serverCertificate.Certificate.CertificateType,
                    "wrong certificate type from server");
            }

            public ITlsCredentials GetClientCredentials(CertificateRequest certificateRequest)
            {
                var clientCertType = m_outer.m_clientCertType;
                var context = m_outer.m_context;

                if (clientCertType < 0)
                {
                    Assert.Fail("should not have received a certificate request");
                }

                Assert.AreEqual(clientCertType, context.SecurityParameters.ClientCertificateType,
                    "wrong certificate type in request");

                if (m_credentials == null)
                {
                    switch (clientCertType)
                    {
                    case CertificateType.X509:
                        m_credentials = TlsTestUtilities.LoadSignerCredentials(context,
                            certificateRequest.SupportedSignatureAlgorithms, SignatureAlgorithm.ed25519,
                            "x509-client-ed25519.pem", "x509-client-key-ed25519.pem");
                        break;
                    case CertificateType.RawPublicKey:
                        m_credentials = TlsTestUtilities.CreateRawKeyEd25519Credentials(context);
                        break;
                    default:
                        throw new ArgumentException("Only supports X509 and raw keys");
                    }
                }

                return m_credentials;
            }
        };
    }
}
