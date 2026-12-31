using System;

using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Cms;

namespace Org.BouncyCastle.Crmf
{
    /// <summary>High level wrapper for the CertResponse CRMF structure.</summary>
    public class CertificateResponse
    {
        private readonly CertResponse m_certResponse;

        /// <summary>Wrap a CertResponse structure.</summary>
        /// <param name="certResponse">The ASN.1 structure.</param>
        public CertificateResponse(CertResponse certResponse)
        {
            m_certResponse = certResponse;
        }

        /// <summary>Gets whether the response contains an encrypted certificate.</summary>
        public virtual bool HasEncryptedCertificate =>
            m_certResponse.CertifiedKeyPair.CertOrEncCert.HasEncryptedCertificate;

        /// <summary>Return a CmsEnvelopedData representing the encrypted certificate contained in the response.
        /// </summary>
        /// <value>The enveloped data, if an encrypted certificate is present.</value>
        /// <exception cref="InvalidOperationException">
        /// No encrypted certificate is present, or it is encrypted for more than one recipient.
        /// </exception>
        public virtual CmsEnvelopedData EncryptedCertificate {
        	get {
	            if (!HasEncryptedCertificate)
	                throw new InvalidOperationException("encrypted certificate asked for, none found");

	            CertifiedKeyPair receivedKeyPair = m_certResponse.CertifiedKeyPair;

	            var contentInfo = new Asn1.Cms.ContentInfo(IPkcsObjectIdentifiers.EnvelopedData,
	                receivedKeyPair.CertOrEncCert.EncryptedCert.Value);

	            CmsEnvelopedData envelopedData = new CmsEnvelopedData(contentInfo);

	            if (envelopedData.RecipientInfos.Count != 1)
	                throw new InvalidOperationException("data encrypted for more than one recipient");

	            return envelopedData;
	        }
        }

        // TODO[crmf]

        /// <summary>Return the CmpCertificate representing the plaintext certificate in the response.</summary>
        /// <value>The certificate, if a plaintext certificate is present.</value>
        /// <exception cref="InvalidOperationException">No plaintext certificate is present.</exception>
        public virtual CmpCertificate Certificate {
        	get {
	            if (HasEncryptedCertificate)
	                throw new InvalidOperationException("plaintext certificate asked for, none found");

	            return m_certResponse.CertifiedKeyPair.CertOrEncCert.Certificate;
	        }
        }

        /// <summary>Return this object's underlying ASN.1 structure.</summary>
        public virtual CertResponse ToAsn1Structure() => m_certResponse;
    }
}
