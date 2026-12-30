namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using TlsAgreement = Org.BouncyCastle.Tls.Crypto.TlsAgreement;
using TlsECDomain = Org.BouncyCastle.Tls.Crypto.TlsECDomain;

public partial class BcX448Domain : TlsECDomain {
	protected readonly BcTlsCrypto m_crypto;

	public BcX448Domain(BcTlsCrypto crypto) {
		this.m_crypto = crypto;
	}

	public virtual TlsAgreement CreateECDH() {
		return new BcX448(m_crypto);
	}
}
