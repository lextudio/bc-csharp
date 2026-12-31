using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls.Tests
{
    /// <summary>The client end of the generated <see cref="TlsTestSuite"/> cases, driven by a
    /// <see cref="TlsTestConfig"/>.</summary>
    internal class TlsTestClientImpl
        : MockTlsClient
    {
        protected readonly TlsTestConfig m_config;

        internal TlsTestClientImpl(TlsTestConfig config)
            : base(null)
        {
            this.m_config = config;

            AddTestExtensions = false;
            ProtocolNames = null;
            SupportedVersions = config.clientSupportedVersions;
        }

        public override IDictionary<int, byte[]> ClientExtensions {
        	get {
	            var clientExtensions = base.ClientExtensions;
	            if (clientExtensions != null)
	            {
	                if (!m_config.clientSendSignatureAlgorithms)
	                {
	                    clientExtensions.Remove(ExtensionType.signature_algorithms);
	                    this.m_supportedSignatureAlgorithms = null;
	                }
	                if (!m_config.clientSendSignatureAlgorithmsCert)
	                {
	                    clientExtensions.Remove(ExtensionType.signature_algorithms_cert);
	                    this.m_supportedSignatureAlgorithmsCert = null;
	                }
	            }
	            return clientExtensions;
	        }
        }

        public override IList<int> EarlyKeyShareGroups =>
            m_config.clientEmptyKeyShare ? null : base.EarlyKeyShareGroups;

        protected override IList<SignatureAndHashAlgorithm> SupportedSignatureAlgorithms {
        	get {
	            if (m_config.clientCHSigAlgs != null)
	                return TlsUtilities.GetSupportedSignatureAlgorithms(m_context, m_config.clientCHSigAlgs);

	            return base.SupportedSignatureAlgorithms;
	        }
        }

        public override bool IsFallback => m_config.clientFallback;

        protected override void VerifyServerCertificate(ITlsServerCertificate serverCertificate)
        {
            TlsTestUtilities.VerifyServerCertificate(m_context, serverCertificate,
                TlsTestUtilities.TrustedServerCertResources, m_config.clientCheckSigAlgOfServerCerts);
        }

        protected override ITlsCredentials SelectClientCredentials(CertificateRequest certificateRequest)
        {
            if (m_config.serverCertReq == TlsTestConfig.ServerCertReqNone)
                throw new InvalidOperationException();
            if (m_config.clientAuth == TlsTestConfig.ClientAuthNone)
                return null;

            if (!TlsUtilities.IsTlsV13(m_context))
            {
                short[] certificateTypes = certificateRequest.CertificateTypes;
                if (certificateTypes == null || !Arrays.Contains(certificateTypes, ClientCertificateType.rsa_sign))
                    return null;
            }

            var supportedSigAlgs = certificateRequest.SupportedSignatureAlgorithms;
            if (supportedSigAlgs != null && m_config.clientAuthSigAlg != null)
            {
                supportedSigAlgs = TlsUtilities.VectorOfOne(m_config.clientAuthSigAlg);
            }

            // TODO[tls13] Check also supportedSigAlgsCert against the chain signature(s)

            ITlsCredentialedSigner signerCredentials = TlsTestUtilities.LoadSignerCredentials(m_context,
                supportedSigAlgs, SignatureAlgorithm.rsa, "x509-client-rsa.pem", "x509-client-key-rsa.pem");
            if (signerCredentials == null && supportedSigAlgs != null)
            {
                SignatureAndHashAlgorithm pss = SignatureAndHashAlgorithm.rsa_pss_rsae_sha256;
                if (TlsUtilities.ContainsSignatureAlgorithm(supportedSigAlgs, pss))
                {
                    signerCredentials = TlsTestUtilities.LoadSignerCredentials(m_context,
                        new string[]{ "x509-client-rsa.pem" }, "x509-client-key-rsa.pem", pss);
                }
            }

            if (m_config.clientAuth == TlsTestConfig.ClientAuthValid)
                return signerCredentials;

            return new MyTlsCredentialedSigner(this, signerCredentials);
        }

        protected virtual Certificate CorruptCertificate(Certificate cert)
        {
            CertificateEntry[] certEntryList = cert.CertificateEntryList;
            CertificateEntry ee = certEntryList[0];
            ITlsCertificate corruptCert = CorruptCertificateSignature(ee.Certificate);
            certEntryList[0] = new CertificateEntry(corruptCert, ee.Extensions);
            return new Certificate(cert.CertificateRequestContext, certEntryList);
        }

        protected virtual ITlsCertificate CorruptCertificateSignature(ITlsCertificate tlsCertificate)
        {
            X509CertificateStructure cert = X509CertificateStructure.GetInstance(tlsCertificate.Encoded);

            Asn1EncodableVector v = new Asn1EncodableVector();
            v.Add(cert.TbsCertificate);
            v.Add(cert.SignatureAlgorithm);
            v.Add(CorruptSignature(cert.Signature));

            cert = X509CertificateStructure.GetInstance(new DerSequence(v));

            return Crypto.CreateCertificate(cert.GetEncoded(Asn1Encodable.Der));
        }

        protected virtual DerBitString CorruptSignature(DerBitString bs)
        {
            return new DerBitString(CorruptBit(bs.Octets));
        }

        protected virtual byte[] CorruptBit(byte[] bs)
        {
            bs = Arrays.Clone(bs);

            // Flip a random bit
            int bit = m_context.Crypto.SecureRandom.Next(bs.Length << 3);
            bs[bit >> 3] ^= (byte)(1 << (bit & 7));

            return bs;
        }

        internal class MyTlsCredentialedSigner
            : ITlsCredentialedSigner
        {
            private readonly TlsTestClientImpl m_outer;
            private readonly ITlsCredentialedSigner m_inner;

            internal MyTlsCredentialedSigner(TlsTestClientImpl outer, ITlsCredentialedSigner inner)
            {
                this.m_outer = outer;
                this.m_inner = inner;
            }

            public virtual byte[] GenerateRawSignature(byte[] hash)
            {
                byte[] sig = m_inner.GenerateRawSignature(hash);

                if (m_outer.m_config.clientAuth == TlsTestConfig.ClientAuthInvalidVerify)
                {
                    sig = m_outer.CorruptBit(sig);
                }

                return sig;
            }

            public virtual Certificate Certificate
            {
                get
                {
                    Certificate cert = m_inner.Certificate;

                    if (m_outer.m_config.clientAuth == TlsTestConfig.ClientAuthInvalidCert)
                    {
                        cert = m_outer.CorruptCertificate(cert);
                    }

                    return cert;
                }
            }

            public virtual SignatureAndHashAlgorithm SignatureAndHashAlgorithm
            {
                get { return m_inner.SignatureAndHashAlgorithm; }
            }

            public virtual ITlsStreamSigner StreamSigner {
            	get {
	                ITlsStreamSigner streamSigner = m_inner.StreamSigner;

	                if (streamSigner != null && m_outer.m_config.clientAuth == TlsTestConfig.ClientAuthInvalidVerify)
	                    return new CorruptingStreamSigner(m_outer, streamSigner);

	                return streamSigner;
	            }
            }
        }

        internal class CorruptingStreamSigner
            : ITlsStreamSigner
        {
            private readonly TlsTestClientImpl m_outer;
            private readonly ITlsStreamSigner m_inner;

            internal CorruptingStreamSigner(TlsTestClientImpl outer, ITlsStreamSigner inner)
            {
                this.m_outer = outer;
                this.m_inner = inner;
            }

            public Stream Stream
            {
                get { return m_inner.Stream; }
            }

            public byte[] Signature {
            	get {
	                return m_outer.CorruptBit(m_inner.Signature);
	            }
            }
        }
    }
}
