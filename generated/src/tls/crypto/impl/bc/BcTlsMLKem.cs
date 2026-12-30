namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using TlsAgreement = Org.BouncyCastle.Tls.Crypto.TlsAgreement;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

public partial class BcTlsMLKem : TlsAgreement {
	protected readonly BcTlsMLKemDomain m_domain;

	protected MLKemPrivateKeyParameters m_privateKey;

	protected MLKemPublicKeyParameters m_publicKey;

	protected TlsSecret m_secret;

	public BcTlsMLKem(BcTlsMLKemDomain domain) {
		this.m_domain = domain;
	}

	public virtual byte[] GenerateEphemeral() {
		if (m_domain.IsServer) {
			ISecretWithEncapsulation encap = m_domain.Encapsulate(m_publicKey);
			this.m_publicKey = null;
			this.m_secret = m_domain.AdoptLocalSecret(encap.GetSecret());
			return encap.GetEncapsulation();
		}
		else {
			AsymmetricCipherKeyPair kp = m_domain.GenerateKeyPair();
			this.m_privateKey = (MLKemPrivateKeyParameters)kp.Private;
			return m_domain.EncodePublicKey((MLKemPublicKeyParameters)kp.Public);
		}
	}

	public virtual void ReceivePeerValue(byte[] peerValue) {
		if (m_domain.IsServer) {
			this.m_publicKey = m_domain.DecodePublicKey(peerValue);
		}
		else {
			this.m_secret = m_domain.Decapsulate(m_privateKey, peerValue);
			this.m_privateKey = null;
		}
	}

	public virtual TlsSecret CalculateSecret() {
		TlsSecret secret = this.m_secret;
		this.m_secret = null;
		return secret;
	}
}
