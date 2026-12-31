namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using DHPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPrivateKeyParameters;
using DHPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>Support class for ephemeral Diffie-Hellman using the BC light-weight library.</summary>
public partial class BcTlsDH : ITlsAgreement {
	protected readonly BcTlsDHDomain m_domain;

	protected AsymmetricCipherKeyPair m_localKeyPair;

	protected DHPublicKeyParameters m_peerPublicKey;

	public BcTlsDH(BcTlsDHDomain domain) {
		this.m_domain = domain;
	}

	public virtual byte[] GenerateEphemeral() {
		this.m_localKeyPair = m_domain.GenerateKeyPair();
		return m_domain.EncodePublicKey((DHPublicKeyParameters)m_localKeyPair.Public);
	}

	public virtual void ReceivePeerValue(byte[] peerValue) {
		this.m_peerPublicKey = m_domain.DecodePublicKey(peerValue);
	}

	public virtual ITlsSecret CalculateSecret() {
		return m_domain.CalculateDHAgreement((DHPrivateKeyParameters)m_localKeyPair.Private, m_peerPublicKey);
	}
}
