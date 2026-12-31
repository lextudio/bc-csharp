namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using DigitallySigned = Org.BouncyCastle.Tls.DigitallySigned;
using ITlsStreamVerifier = Org.BouncyCastle.Tls.Crypto.ITlsStreamVerifier;
using ITlsVerifier = Org.BouncyCastle.Tls.Crypto.ITlsVerifier;

public abstract partial class BcTlsVerifier : ITlsVerifier {
	protected readonly BcTlsCrypto m_crypto;

	protected readonly AsymmetricKeyParameter m_publicKey;

	protected BcTlsVerifier(BcTlsCrypto crypto, AsymmetricKeyParameter publicKey) {
		if (crypto == null) {
			throw new System.ArgumentNullException(null, "'crypto' cannot be null");
		}
		if (publicKey == null) {
			throw new System.ArgumentNullException(null, "'publicKey' cannot be null");
		}
		if (publicKey.IsPrivate) {
			throw new System.ArgumentException("'publicKey' must be public");
		}
		this.m_crypto = crypto;
		this.m_publicKey = publicKey;
	}

	public virtual ITlsStreamVerifier GetStreamVerifier(DigitallySigned digitallySigned) {
		return null;
	}

	public abstract bool VerifyRawSignature(DigitallySigned a0, byte[] a1);
}
