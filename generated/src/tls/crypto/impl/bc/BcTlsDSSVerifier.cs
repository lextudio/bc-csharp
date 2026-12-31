namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using DigitallySigned = Org.BouncyCastle.Tls.DigitallySigned;
using DsaDigestSigner = Org.BouncyCastle.Crypto.Signers.DsaDigestSigner;
using IDsa = Org.BouncyCastle.Crypto.IDsa;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using NullDigest = Org.BouncyCastle.Crypto.Digests.NullDigest;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;

/// <summary>
/// BC light-weight base class for the verifiers supporting the two DSA style algorithms from FIPS PUB 186-4: DSA and ECDSA.
/// </summary>
public abstract partial class BcTlsDssVerifier : BcTlsVerifier {
	protected BcTlsDssVerifier(BcTlsCrypto crypto, AsymmetricKeyParameter publicKey) : base(crypto, publicKey) {
	}

	protected abstract IDsa CreateDsaImpl();

	protected abstract short SignatureAlgorithm { get; }

	public override bool VerifyRawSignature(DigitallySigned digitallySigned, byte[] hash) {
		SignatureAndHashAlgorithm algorithm = digitallySigned.Algorithm;
		if (algorithm != null && algorithm.Signature != SignatureAlgorithm) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		ISigner signer = new DsaDigestSigner(CreateDsaImpl(), new NullDigest());
		signer.Init(false, m_publicKey);
		if (algorithm == null) {
			// Note: Only use the SHA1 part of the (MD5/SHA1) hash
			signer.BlockUpdate(hash, 16, 20);
		}
		else {
			signer.BlockUpdate(hash, 0, hash.Length);
		}
		return signer.VerifySignature(digitallySigned.Signature);
	}
}
