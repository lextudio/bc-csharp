namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ParametersWithID = Org.BouncyCastle.Crypto.Parameters.ParametersWithID;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SM2Signer = Org.BouncyCastle.Crypto.Signers.SM2Signer;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using ITlsStreamSigner = Org.BouncyCastle.Tls.Crypto.ITlsStreamSigner;

public partial class BcTlsSM2Signer : BcTlsSigner {
	protected readonly byte[] identifier;

	public BcTlsSM2Signer(BcTlsCrypto crypto, ECPrivateKeyParameters privateKey, int signatureScheme) : base(crypto, privateKey) {
		if (SignatureScheme.sm2sig_sm3 != signatureScheme) {
			throw new System.ArgumentException("'signatureScheme' " + SignatureScheme.GetText(signatureScheme) + " is not SM2");
		}
		this.identifier = global::Org.BouncyCastle.Utilities.Strings.ToByteArray("TLSv1.3+GM+Cipher+Suite");
	}

	public override ITlsStreamSigner GetStreamSigner(SignatureAndHashAlgorithm algorithm) {
		if (algorithm == null || SignatureScheme.From(algorithm) != SignatureScheme.sm2sig_sm3) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		ParametersWithRandom parametersWithRandom = new ParametersWithRandom(m_privateKey, m_crypto.SecureRandom);
		ParametersWithID parametersWithID = new ParametersWithID(parametersWithRandom, identifier);
		SM2Signer signer = new SM2Signer();
		signer.Init(true, parametersWithID);
		return new BcTlsStreamSigner(signer);
	}
}
