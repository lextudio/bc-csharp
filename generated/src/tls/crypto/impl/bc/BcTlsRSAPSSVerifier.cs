namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using DigitallySigned = Org.BouncyCastle.Tls.DigitallySigned;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using PssSigner = Org.BouncyCastle.Crypto.Signers.PssSigner;
using RsaEngine = Org.BouncyCastle.Crypto.Engines.RsaEngine;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;

/// <summary>Operator supporting the verification of RSASSA-PSS signatures using the BC light-weight API.</summary>
public partial class BcTlsRsaPssVerifier : BcTlsVerifier {
	private readonly int signatureScheme;

	public BcTlsRsaPssVerifier(BcTlsCrypto crypto, RsaKeyParameters publicKey, int signatureScheme) : base(crypto, publicKey) {
		if (!SignatureScheme.IsRsaPss(signatureScheme)) {
			throw new System.ArgumentException("'signatureScheme' " + SignatureScheme.GetText(signatureScheme) + " is not RSA/PSS");
		}
		this.signatureScheme = signatureScheme;
	}

	public override bool VerifyRawSignature(DigitallySigned digitallySigned, byte[] hash) {
		SignatureAndHashAlgorithm algorithm = digitallySigned.Algorithm;
		if (algorithm == null || SignatureScheme.From(algorithm) != signatureScheme) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		int cryptoHashAlgorithm = SignatureScheme.GetCryptoHashAlgorithm(signatureScheme);
		IDigest digest = m_crypto.CreateDigest(cryptoHashAlgorithm);
		PssSigner verifier = PssSigner.CreateRawSigner(new RsaEngine(), digest);
		verifier.Init(false, m_publicKey);
		verifier.BlockUpdate(hash, 0, hash.Length);
		return verifier.VerifySignature(digitallySigned.Signature);
	}
}
