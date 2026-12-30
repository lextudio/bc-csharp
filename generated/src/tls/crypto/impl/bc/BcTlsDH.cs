namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using DHPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPrivateKeyParameters;
using DHPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters;
using TlsAgreement = Org.BouncyCastle.Tls.Crypto.TlsAgreement;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

/*
 * Support class for ephemeral Diffie-Hellman using the BC light-weight library.
 */
public partial class BcTlsDH : TlsAgreement {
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

	public virtual TlsSecret CalculateSecret() {
		return m_domain.CalculateDHAgreement((DHPrivateKeyParameters)m_localKeyPair.Private, m_peerPublicKey);
	}
}
