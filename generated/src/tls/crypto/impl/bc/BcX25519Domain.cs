namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using TlsAgreement = Org.BouncyCastle.Tls.Crypto.TlsAgreement;
using TlsECDomain = Org.BouncyCastle.Tls.Crypto.TlsECDomain;

public partial class BcX25519Domain : TlsECDomain {
	protected readonly BcTlsCrypto m_crypto;

	public BcX25519Domain(BcTlsCrypto crypto) {
		this.m_crypto = crypto;
	}

	public virtual TlsAgreement CreateECDH() {
		return new BcX25519(m_crypto);
	}
}
