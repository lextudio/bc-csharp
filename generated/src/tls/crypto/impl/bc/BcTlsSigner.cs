namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using TlsSigner = Org.BouncyCastle.Tls.Crypto.TlsSigner;
using TlsStreamSigner = Org.BouncyCastle.Tls.Crypto.TlsStreamSigner;

public abstract partial class BcTlsSigner : TlsSigner {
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

	public virtual TlsStreamSigner GetStreamSigner(SignatureAndHashAlgorithm algorithm) {
		return null;
	}
}
