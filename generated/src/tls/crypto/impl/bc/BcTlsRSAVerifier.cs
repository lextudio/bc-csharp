namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using DigitallySigned = Org.BouncyCastle.Tls.DigitallySigned;
using GenericSigner = Org.BouncyCastle.Crypto.Signers.GenericSigner;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using NullDigest = Org.BouncyCastle.Crypto.Digests.NullDigest;
using Pkcs1Encoding = Org.BouncyCastle.Crypto.Encodings.Pkcs1Encoding;
using RsaBlindedEngine = Org.BouncyCastle.Crypto.Engines.RsaBlindedEngine;
using RsaDigestSigner = Org.BouncyCastle.Crypto.Signers.RsaDigestSigner;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SignatureAlgorithm = Org.BouncyCastle.Tls.SignatureAlgorithm;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

/// <summary>
/// Operator supporting the verification of RSASSA-PKCS1-v1_5 signatures using the BC light-weight API.
/// </summary>
public partial class BcTlsRsaVerifier : BcTlsVerifier {
	public BcTlsRsaVerifier(BcTlsCrypto crypto, RsaKeyParameters publicKey) : base(crypto, publicKey) {
	}

	public override bool VerifyRawSignature(DigitallySigned digitallySigned, byte[] hash) {
		IDigest nullDigest = new NullDigest();
		SignatureAndHashAlgorithm algorithm = digitallySigned.Algorithm;
		ISigner signer;
		if (algorithm != null) {
			if (algorithm.Signature != SignatureAlgorithm.rsa) {
				throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
			}
			/*
			 * RFC 5246 4.7. In RSA signing, the opaque vector contains the signature generated
			 * using the RSASSA-PKCS1-v1_5 signature scheme defined in [PKCS1].
			 */
			signer = new RsaDigestSigner(nullDigest, TlsUtilities.GetOidForHashAlgorithm(algorithm.Hash));
		}
		else {
			/*
			 * RFC 5246 4.7. Note that earlier versions of TLS used a different RSA signature scheme
			 * that did not include a DigestInfo encoding.
			 */
			signer = new GenericSigner(new Pkcs1Encoding(new RsaBlindedEngine()), nullDigest);
		}
		signer.Init(false, m_publicKey);
		signer.BlockUpdate(hash, 0, hash.Length);
		return signer.VerifySignature(digitallySigned.Signature);
	}
}
