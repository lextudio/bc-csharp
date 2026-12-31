namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using GenericSigner = Org.BouncyCastle.Crypto.Signers.GenericSigner;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using NullDigest = Org.BouncyCastle.Crypto.Digests.NullDigest;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using Pkcs1Encoding = Org.BouncyCastle.Crypto.Encodings.Pkcs1Encoding;
using RsaBlindedEngine = Org.BouncyCastle.Crypto.Engines.RsaBlindedEngine;
using RsaDigestSigner = Org.BouncyCastle.Crypto.Signers.RsaDigestSigner;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SignatureAlgorithm = Org.BouncyCastle.Tls.SignatureAlgorithm;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

/// <summary>
/// Operator supporting the generation of RSASSA-PKCS1-v1_5 signatures using the BC light-weight API.
/// </summary>
public partial class BcTlsRsaSigner : BcTlsSigner {
	/// <remarks>Deprecated. Use constructor without 'publicKey' parameter.</remarks>
	public BcTlsRsaSigner(BcTlsCrypto crypto, RsaKeyParameters privateKey, RsaKeyParameters publicKey) : this(crypto, privateKey) {
	}

	public BcTlsRsaSigner(BcTlsCrypto crypto, RsaKeyParameters privateKey) : base(crypto, privateKey) {
	}

	public override byte[] GenerateRawSignature(SignatureAndHashAlgorithm algorithm, byte[] hash) {
		IDigest nullDigest = new NullDigest();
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
