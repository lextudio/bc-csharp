namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsImplUtilities = Org.BouncyCastle.Tls.Crypto.Impl.TlsImplUtilities;
using ITlsSigner = Org.BouncyCastle.Tls.Crypto.ITlsSigner;
using ITlsStreamSigner = Org.BouncyCastle.Tls.Crypto.ITlsStreamSigner;

/// <summary>
/// Container class for generating signatures that carries the signature type, parameters, public key certificate and public key's associated signer object.
/// </summary>
public partial class DefaultTlsCredentialedSigner : ITlsCredentialedSigner {
	protected TlsCryptoParameters m_cryptoParams;

	protected global::Org.BouncyCastle.Tls.Certificate m_certificate;

	protected global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm m_signatureAndHashAlgorithm;

	protected ITlsSigner m_signer;

	public DefaultTlsCredentialedSigner(TlsCryptoParameters cryptoParams, ITlsSigner signer, global::Org.BouncyCastle.Tls.Certificate certificate, global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm signatureAndHashAlgorithm) {
		if (certificate == null) {
			throw new System.ArgumentException("'certificate' cannot be null");
		}
		if (certificate.IsEmpty) {
			throw new System.ArgumentException("'certificate' cannot be empty");
		}
		if (signer == null) {
			throw new System.ArgumentException("'signer' cannot be null");
		}
		this.m_signer = signer;
		this.m_cryptoParams = cryptoParams;
		this.m_certificate = certificate;
		this.m_signatureAndHashAlgorithm = signatureAndHashAlgorithm;
	}

	public virtual global::Org.BouncyCastle.Tls.Certificate Certificate {
		get {
			return m_certificate;
		}
	}

	public virtual byte[] GenerateRawSignature(byte[] hash) {
		return m_signer.GenerateRawSignature(EffectiveAlgorithm, hash);
	}

	public virtual global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm SignatureAndHashAlgorithm {
		get {
			return m_signatureAndHashAlgorithm;
		}
	}

	public virtual ITlsStreamSigner StreamSigner {
		get {
			return m_signer.GetStreamSigner(EffectiveAlgorithm);
		}
	}

	protected virtual global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm EffectiveAlgorithm {
		get {
			global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm algorithm = null;
			if (TlsImplUtilities.IsTlsV12(m_cryptoParams)) {
				algorithm = SignatureAndHashAlgorithm;
				if (algorithm == null) {
					throw new System.InvalidOperationException("'signatureAndHashAlgorithm' cannot be null for (D)TLS 1.2+");
				}
			}
			return algorithm;
		}
	}
}
