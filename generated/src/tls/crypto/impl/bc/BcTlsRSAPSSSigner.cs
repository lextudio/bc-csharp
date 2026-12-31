namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using PssSigner = Org.BouncyCastle.Crypto.Signers.PssSigner;
using RsaBlindedEngine = Org.BouncyCastle.Crypto.Engines.RsaBlindedEngine;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;

/// <summary>Operator supporting the generation of RSASSA-PSS signatures using the BC light-weight API.</summary>
public partial class BcTlsRsaPssSigner : BcTlsSigner {
	private readonly int signatureScheme;

	public BcTlsRsaPssSigner(BcTlsCrypto crypto, RsaKeyParameters privateKey, int signatureScheme) : base(crypto, privateKey) {
		if (!SignatureScheme.IsRsaPss(signatureScheme)) {
			throw new System.ArgumentException("'signatureScheme' " + SignatureScheme.GetText(signatureScheme) + " is not RSA/PSS");
		}
		this.signatureScheme = signatureScheme;
	}

	public override byte[] GenerateRawSignature(SignatureAndHashAlgorithm algorithm, byte[] hash) {
		if (algorithm == null || SignatureScheme.From(algorithm) != signatureScheme) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		int cryptoHashAlgorithm = SignatureScheme.GetCryptoHashAlgorithm(signatureScheme);
		IDigest digest = m_crypto.CreateDigest(cryptoHashAlgorithm);
		PssSigner signer = PssSigner.CreateRawSigner(new RsaBlindedEngine(), digest);
		signer.Init(true, new ParametersWithRandom(m_privateKey, m_crypto.SecureRandom));
		signer.BlockUpdate(hash, 0, hash.Length);
		try {
			return signer.GenerateSignature();
		}
		catch (CryptoException e) {
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}
}
