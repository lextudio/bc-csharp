namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Extension = Org.BouncyCastle.Asn1.X509.Extension;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using KeyUsage = Org.BouncyCastle.Asn1.X509.KeyUsage;
using TlsCertificate = Org.BouncyCastle.Tls.Crypto.TlsCertificate;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

/*
 * Implementation class for a single X.509 certificate based on the BC light-weight API.
 */
public partial class BcTlsCertificate : BcTlsRawKeyCertificate {
	public static BcTlsCertificate Convert(BcTlsCrypto crypto, TlsCertificate certificate) {
		if (certificate is BcTlsCertificate) {
			return (BcTlsCertificate)certificate;
		}
		return new BcTlsCertificate(crypto, certificate.GetEncoded());
	}

	public static X509CertificateStructure ParseCertificate(byte[] encoding) {
		try {
			Asn1Object asn1 = TlsUtilities.ReadAsn1Object(encoding);
			return X509CertificateStructure.GetInstance(asn1);
		}
		catch (System.ArgumentException e) {
			throw new TlsFatalAlert(AlertDescription.bad_certificate, e);
		}
	}

	protected readonly X509CertificateStructure m_certificate;

	public BcTlsCertificate(BcTlsCrypto crypto, byte[] encoding) : this(crypto, ParseCertificate(encoding)) {
	}

	public BcTlsCertificate(BcTlsCrypto crypto, X509CertificateStructure certificate) : base(crypto, certificate.SubjectPublicKeyInfo) {
		this.m_certificate = certificate;
	}

	public virtual X509CertificateStructure GetCertificate() {
		return m_certificate;
	}

	public override byte[] GetEncoded() {
		return m_certificate.GetEncoded(IAsn1Encoding.DER);
	}

	public override byte[] GetExtension(DerObjectIdentifier extensionOID) {
		Extensions extensions = Extensions.GetInstance(m_certificate.TbsCertificate.Extensions);
		if (extensions != null) {
			Extension extension = extensions.GetExtension(extensionOID);
			if (extension != null) {
				return Arrays.Clone(extension.ExtnValue.GetOctets());
			}
		}
		return null;
	}

	public override BigInteger SerialNumber {
		get {
			return m_certificate.SerialNumber.Value;
		}
	}

	public override string SigAlgOid {
		get {
			return m_certificate.SignatureAlgorithm.Algorithm.Id;
		}
	}

	public override Asn1Encodable GetSigAlgParams() {
		return m_certificate.SignatureAlgorithm.Parameters;
	}

	protected override bool SupportsKeyUsage(int keyUsageBit) {
		Extensions exts = Extensions.GetInstance(m_certificate.TbsCertificate.Extensions);
		if (exts != null) {
			KeyUsage ku = KeyUsage.FromExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(exts));
			if (ku != null) {
				int bits = ku.GetBytes()[0] & 0xff;
				if ((bits & keyUsageBit) != keyUsageBit) {
					return false;
				}
			}
		}
		return true;
	}
}
