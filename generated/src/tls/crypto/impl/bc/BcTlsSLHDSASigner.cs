namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using MessageSignerAdapter = Org.BouncyCastle.Pqc.Crypto.MessageSignerAdapter;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using PqcUtilities = Org.BouncyCastle.Tls.Crypto.Impl.PqcUtilities;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using SlhDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPrivateKeyParameters;
using SlhDsaSigner = Org.BouncyCastle.Crypto.Signers.SlhDsaSigner;
using ITlsStreamSigner = Org.BouncyCastle.Tls.Crypto.ITlsStreamSigner;

public partial class BcTlsSlhDsaSigner : BcTlsSigner {
	public static BcTlsSlhDsaSigner Create(BcTlsCrypto crypto, SlhDsaPrivateKeyParameters privateKey, int signatureScheme) {
		if (signatureScheme != PqcUtilities.GetSlhDsaSignatureScheme(privateKey.Parameters)) {
			return null;
		}
		return new BcTlsSlhDsaSigner(crypto, privateKey, signatureScheme);
	}

	private readonly int signatureScheme;

	private BcTlsSlhDsaSigner(BcTlsCrypto crypto, SlhDsaPrivateKeyParameters privateKey, int signatureScheme) : base(crypto, privateKey) {
		if (!SignatureScheme.IsSlhDsa(signatureScheme)) {
			throw new System.ArgumentException("'signatureScheme' " + SignatureScheme.GetText(signatureScheme) + " is not SLH-DSA");
		}
		this.signatureScheme = signatureScheme;
	}

	public override ITlsStreamSigner GetStreamSigner(SignatureAndHashAlgorithm algorithm) {
		if (algorithm == null || SignatureScheme.From(algorithm) != signatureScheme) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		/*
		 * draft-reddy-tls-slhdsa-01 2. [..], the context parameter [..] MUST be set to the empty string.
		 */
		SlhDsaSigner signer = new SlhDsaSigner();
		signer.Init(true, new ParametersWithRandom(m_privateKey, m_crypto.SecureRandom));
		return new BcTlsStreamSigner(new MessageSignerAdapter(signer));
	}
}
