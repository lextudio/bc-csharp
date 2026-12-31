namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using DsaDigestSigner = Org.BouncyCastle.Crypto.Signers.DsaDigestSigner;
using ECDsaSigner = Org.BouncyCastle.Crypto.Signers.ECDsaSigner;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using HMacDsaKCalculator = Org.BouncyCastle.Crypto.Signers.HMacDsaKCalculator;
using IDsa = Org.BouncyCastle.Crypto.IDsa;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using NullDigest = Org.BouncyCastle.Crypto.Digests.NullDigest;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;

/// <summary>
/// Implementation class for generation of ECDSA signatures in TLS 1.3+ using the BC light-weight API.
/// </summary>
public partial class BcTlsECDsa13Signer : BcTlsSigner {
	private readonly int signatureScheme;

	public BcTlsECDsa13Signer(BcTlsCrypto crypto, ECPrivateKeyParameters privateKey, int signatureScheme) : base(crypto, privateKey) {
		if (!SignatureScheme.IsECDsa(signatureScheme)) {
			throw new System.ArgumentException("'signatureScheme' " + SignatureScheme.GetText(signatureScheme) + " is not ECDSA");
		}
		this.signatureScheme = signatureScheme;
	}

	public override byte[] GenerateRawSignature(SignatureAndHashAlgorithm algorithm, byte[] hash) {
		if (algorithm == null || SignatureScheme.From(algorithm) != signatureScheme) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		int cryptoHashAlgorithm = SignatureScheme.GetCryptoHashAlgorithm(signatureScheme);
		IDsa dsa = new ECDsaSigner(new HMacDsaKCalculator(m_crypto.CreateDigest(cryptoHashAlgorithm)));
		ISigner signer = new DsaDigestSigner(dsa, new NullDigest());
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
