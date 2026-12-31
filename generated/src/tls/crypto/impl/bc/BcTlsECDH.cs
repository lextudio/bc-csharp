namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>Support class for ephemeral Elliptic Curve Diffie-Hellman using the BC light-weight library.</summary>
public partial class BcTlsECDH : ITlsAgreement {
	protected readonly BcTlsECDomain m_domain;

	protected AsymmetricCipherKeyPair m_localKeyPair;

	protected ECPublicKeyParameters m_peerPublicKey;

	public BcTlsECDH(BcTlsECDomain domain) {
		this.m_domain = domain;
	}

	public virtual byte[] GenerateEphemeral() {
		this.m_localKeyPair = m_domain.GenerateKeyPair();
		return m_domain.EncodePublicKey((ECPublicKeyParameters)m_localKeyPair.Public);
	}

	public virtual void ReceivePeerValue(byte[] peerValue) {
		this.m_peerPublicKey = m_domain.DecodePublicKey(peerValue);
	}

	public virtual ITlsSecret CalculateSecret() {
		return m_domain.CalculateECDHAgreement((ECPrivateKeyParameters)m_localKeyPair.Private, m_peerPublicKey);
	}
}
