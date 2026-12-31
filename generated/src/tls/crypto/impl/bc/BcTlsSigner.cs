namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using ITlsSigner = Org.BouncyCastle.Tls.Crypto.ITlsSigner;
using ITlsStreamSigner = Org.BouncyCastle.Tls.Crypto.ITlsStreamSigner;

public abstract partial class BcTlsSigner : ITlsSigner {
	protected readonly BcTlsCrypto m_crypto;

	protected readonly AsymmetricKeyParameter m_privateKey;

	protected BcTlsSigner(BcTlsCrypto crypto, AsymmetricKeyParameter privateKey) {
		if (crypto == null) {
			throw new System.ArgumentNullException(null, "'crypto' cannot be null");
		}
		if (privateKey == null) {
			throw new System.ArgumentNullException(null, "'privateKey' cannot be null");
		}
		if (!privateKey.IsPrivate) {
			throw new System.ArgumentException("'privateKey' must be private");
		}
		this.m_crypto = crypto;
		this.m_privateKey = privateKey;
	}

	public virtual byte[] GenerateRawSignature(SignatureAndHashAlgorithm algorithm, byte[] hash) {
		throw new System.NotSupportedException();
	}

	public virtual ITlsStreamSigner GetStreamSigner(SignatureAndHashAlgorithm algorithm) {
		return null;
	}
}
