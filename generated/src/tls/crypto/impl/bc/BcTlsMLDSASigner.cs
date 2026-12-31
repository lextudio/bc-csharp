namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using MLDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters;
using MLDsaSigner = Org.BouncyCastle.Crypto.Signers.MLDsaSigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using PqcUtilities = Org.BouncyCastle.Tls.Crypto.Impl.PqcUtilities;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using ITlsStreamSigner = Org.BouncyCastle.Tls.Crypto.ITlsStreamSigner;

public partial class BcTlsMLDsaSigner : BcTlsSigner {
	public static BcTlsMLDsaSigner Create(BcTlsCrypto crypto, MLDsaPrivateKeyParameters privateKey, int signatureScheme) {
		if (signatureScheme != PqcUtilities.GetMLDsaSignatureScheme(privateKey.Parameters)) {
			return null;
		}
		return new BcTlsMLDsaSigner(crypto, privateKey, signatureScheme);
	}

	private readonly int signatureScheme;

	private BcTlsMLDsaSigner(BcTlsCrypto crypto, MLDsaPrivateKeyParameters privateKey, int signatureScheme) : base(crypto, privateKey) {
		if (!SignatureScheme.isMLDsa(signatureScheme)) {
			throw new System.ArgumentException("'signatureScheme' " + SignatureScheme.GetText(signatureScheme) + " is not ML-DSA");
		}
		this.signatureScheme = signatureScheme;
	}

	public override ITlsStreamSigner GetStreamSigner(SignatureAndHashAlgorithm algorithm) {
		if (algorithm == null || SignatureScheme.From(algorithm) != signatureScheme) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		/*
		 * draft-ietf-tls-mldsa-00 3. The context parameter [..] MUST be the empty string.
		 */
		MLDsaSigner signer = new MLDsaSigner();
		signer.Init(true, new ParametersWithRandom(m_privateKey, m_crypto.SecureRandom));
		return new BcTlsStreamSigner(signer);
	}
}
