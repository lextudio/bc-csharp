namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoHashAlgorithm = Org.BouncyCastle.Tls.Crypto.CryptoHashAlgorithm;
using DsaDigestSigner = Org.BouncyCastle.Crypto.Signers.DsaDigestSigner;
using IDsa = Org.BouncyCastle.Crypto.IDsa;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using NullDigest = Org.BouncyCastle.Crypto.Digests.NullDigest;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using TlsCryptoUtilities = Org.BouncyCastle.Tls.Crypto.TlsCryptoUtilities;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;

/// <summary>
/// BC light-weight base class for the signers implementing the two DSA style algorithms from FIPS PUB 186-4: DSA and ECDSA.
/// </summary>
public abstract partial class BcTlsDssSigner : BcTlsSigner {
	protected BcTlsDssSigner(BcTlsCrypto crypto, AsymmetricKeyParameter privateKey) : base(crypto, privateKey) {
	}

	protected abstract IDsa CreateDsaImpl(int cryptoHashAlgorithm);

	protected abstract short SignatureAlgorithm { get; }

	public override byte[] GenerateRawSignature(SignatureAndHashAlgorithm algorithm, byte[] hash) {
		if (algorithm != null && algorithm.Signature != SignatureAlgorithm) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		int cryptoHashAlgorithm = (null == algorithm) ? CryptoHashAlgorithm.sha1 : TlsCryptoUtilities.GetHash(algorithm.Hash);
		ISigner signer = new DsaDigestSigner(CreateDsaImpl(cryptoHashAlgorithm), new NullDigest());
		signer.Init(true, new ParametersWithRandom(m_privateKey, m_crypto.SecureRandom));
		if (algorithm == null) {
			// Note: Only use the SHA1 part of the (MD5/SHA1) hash
			signer.BlockUpdate(hash, 16, 20);
		}
		else {
			signer.BlockUpdate(hash, 0, hash.Length);
		}
		try {
			return signer.GenerateSignature();
		}
		catch (CryptoException e) {
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}
}
