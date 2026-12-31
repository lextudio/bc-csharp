namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using DHPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPrivateKeyParameters;
using DHPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using ITlsCredentialedAgreement = Org.BouncyCastle.Tls.ITlsCredentialedAgreement;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>
/// Credentialed class generating agreed secrets from a peer's public key for our end of the TLS connection using the BC light-weight API.
/// </summary>
public partial class BcDefaultTlsCredentialedAgreement : ITlsCredentialedAgreement {
	protected ITlsCredentialedAgreement m_agreementCredentials;

	public BcDefaultTlsCredentialedAgreement(BcTlsCrypto crypto, global::Org.BouncyCastle.Tls.Certificate certificate, AsymmetricKeyParameter privateKey) {
		if (crypto == null) {
			throw new System.ArgumentException("'crypto' cannot be null");
		}
		if (certificate == null) {
			throw new System.ArgumentException("'certificate' cannot be null");
		}
		if (certificate.IsEmpty) {
			throw new System.ArgumentException("'certificate' cannot be empty");
		}
		if (privateKey == null) {
			throw new System.ArgumentException("'privateKey' cannot be null");
		}
		if (!privateKey.IsPrivate) {
			throw new System.ArgumentException("'privateKey' must be private");
		}
		if (privateKey is DHPrivateKeyParameters) {
			m_agreementCredentials = new BcDefaultTlsCredentialedAgreement.DHCredentialedAgreement(crypto, certificate, (DHPrivateKeyParameters)privateKey);
		}
		else if (privateKey is ECPrivateKeyParameters) {
			m_agreementCredentials = new BcDefaultTlsCredentialedAgreement.ECCredentialedAgreement(crypto, certificate, (ECPrivateKeyParameters)privateKey);
		}
		else {
			throw new System.ArgumentException("'privateKey' type not supported: " + privateKey.GetType().GetName());
		}
	}

	public virtual global::Org.BouncyCastle.Tls.Certificate Certificate {
		get {
			return m_agreementCredentials.Certificate;
		}
	}

	public virtual ITlsSecret GenerateAgreement(ITlsCertificate peerCertificate) {
		return m_agreementCredentials.GenerateAgreement(peerCertificate);
	}

	internal partial class DHCredentialedAgreement : ITlsCredentialedAgreement {
		internal readonly BcTlsCrypto m_crypto;

		internal readonly global::Org.BouncyCastle.Tls.Certificate m_certificate;

		internal readonly DHPrivateKeyParameters m_privateKey;

		internal DHCredentialedAgreement(BcTlsCrypto crypto, global::Org.BouncyCastle.Tls.Certificate certificate, DHPrivateKeyParameters privateKey) {
			this.m_crypto = crypto;
			this.m_certificate = certificate;
			this.m_privateKey = privateKey;
		}

		public virtual ITlsSecret GenerateAgreement(ITlsCertificate peerCertificate) {
			DHPublicKeyParameters peerPublicKey = BcTlsCertificate.Convert(m_crypto, peerCertificate).PubKeyDH;
			return BcTlsDHDomain.CalculateDHAgreement(m_crypto, m_privateKey, peerPublicKey, false);
		}

		public virtual global::Org.BouncyCastle.Tls.Certificate Certificate {
			get {
				return m_certificate;
			}
		}
	}

	internal partial class ECCredentialedAgreement : ITlsCredentialedAgreement {
		internal readonly BcTlsCrypto m_crypto;

		internal readonly global::Org.BouncyCastle.Tls.Certificate m_certificate;

		internal readonly ECPrivateKeyParameters m_privateKey;

		internal ECCredentialedAgreement(BcTlsCrypto crypto, global::Org.BouncyCastle.Tls.Certificate certificate, ECPrivateKeyParameters privateKey) {
			this.m_crypto = crypto;
			this.m_certificate = certificate;
			this.m_privateKey = privateKey;
		}

		public virtual ITlsSecret GenerateAgreement(ITlsCertificate peerCertificate) {
			ECPublicKeyParameters peerPublicKey = BcTlsCertificate.Convert(m_crypto, peerCertificate).PubKeyEC;
			return BcTlsECDomain.CalculateECDHAgreement(m_crypto, m_privateKey, peerPublicKey);
		}

		public virtual global::Org.BouncyCastle.Tls.Certificate Certificate {
			get {
				return m_certificate;
			}
		}
	}
}
