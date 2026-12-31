namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using ITlsECDomain = Org.BouncyCastle.Tls.Crypto.ITlsECDomain;

public partial class BcX25519Domain : ITlsECDomain {
	protected readonly BcTlsCrypto m_crypto;

	public BcX25519Domain(BcTlsCrypto crypto) {
		this.m_crypto = crypto;
	}

	public virtual ITlsAgreement CreateECDH() {
		return new BcX25519(m_crypto);
	}
}
