namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using ITlsECDomain = Org.BouncyCastle.Tls.Crypto.ITlsECDomain;

public partial class BcX448Domain : ITlsECDomain {
	protected readonly BcTlsCrypto m_crypto;

	public BcX448Domain(BcTlsCrypto crypto) {
		this.m_crypto = crypto;
	}

	public virtual ITlsAgreement CreateECDH() {
		return new BcX448(m_crypto);
	}
}
