namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BlowfishEngine = Org.BouncyCastle.Crypto.Engines.BlowfishEngine;
using CamelliaEngine = Org.BouncyCastle.Crypto.Engines.CamelliaEngine;
using Cast5Engine = Org.BouncyCastle.Crypto.Engines.Cast5Engine;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DesEdeEngine = Org.BouncyCastle.Crypto.Engines.DesEdeEngine;
using DesEngine = Org.BouncyCastle.Crypto.Engines.DesEngine;
using DsaDigestSigner = Org.BouncyCastle.Crypto.Signers.DsaDigestSigner;
using DsaSigner = Org.BouncyCastle.Crypto.Signers.DsaSigner;
using ECDsaSigner = Org.BouncyCastle.Crypto.Signers.ECDsaSigner;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using Ed25519Signer = Org.BouncyCastle.Crypto.Signers.Ed25519Signer;
using Ed448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters;
using Ed448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PublicKeyParameters;
using Ed448Signer = Org.BouncyCastle.Crypto.Signers.Ed448Signer;
using ElGamalEngine = Org.BouncyCastle.Crypto.Engines.ElGamalEngine;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using IWrapper = Org.BouncyCastle.Crypto.IWrapper;
using IdeaEngine = Org.BouncyCastle.Crypto.Engines.IdeaEngine;
using MD2Digest = Org.BouncyCastle.Crypto.Digests.MD2Digest;
using MD5Digest = Org.BouncyCastle.Crypto.Digests.MD5Digest;
using MLDsaCompositePublicBcpgKey = Org.BouncyCastle.Bcpg.MLDsaCompositePublicBcpgKey;
using MLDsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaKeyParameters;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using MLDsaSigner = Org.BouncyCastle.Crypto.Signers.MLDsaSigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using Pkcs1Encoding = Org.BouncyCastle.Crypto.Encodings.Pkcs1Encoding;
using Rfc3394WrapEngine = Org.BouncyCastle.Crypto.Engines.Rfc3394WrapEngine;
using RipeMD160Digest = Org.BouncyCastle.Crypto.Digests.RipeMD160Digest;
using RsaBlindedEngine = Org.BouncyCastle.Crypto.Engines.RsaBlindedEngine;
using RsaDigestSigner = Org.BouncyCastle.Crypto.Signers.RsaDigestSigner;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha1Digest = Org.BouncyCastle.Crypto.Digests.Sha1Digest;
using Sha224Digest = Org.BouncyCastle.Crypto.Digests.Sha224Digest;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha384Digest = Org.BouncyCastle.Crypto.Digests.Sha384Digest;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using SlhDsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaKeyParameters;
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;
using SlhDsaPublicBcpgKey = Org.BouncyCastle.Bcpg.SlhDsaPublicBcpgKey;
using SlhDsaSigner = Org.BouncyCastle.Crypto.Signers.SlhDsaSigner;
using TigerDigest = Org.BouncyCastle.Crypto.Digests.TigerDigest;
using TwofishEngine = Org.BouncyCastle.Crypto.Engines.TwofishEngine;

internal partial class BcImplProvider {
	internal static IDigest CreateDigest(int algorithm) {
		switch (algorithm) {
		case IHashAlgorithmTags.Sha1:
			return new Sha1Digest();
		case IHashAlgorithmTags.Sha224:
			return new Sha224Digest();
		case IHashAlgorithmTags.Sha256:
			return new Sha256Digest();
		case IHashAlgorithmTags.Sha384:
			return new Sha384Digest();
		case IHashAlgorithmTags.Sha512:
			return new Sha512Digest();
		case IHashAlgorithmTags.Sha3_224:
			return new Sha3Digest(224);
		case IHashAlgorithmTags.Sha3_256:
		case IHashAlgorithmTags.Sha3_256Old:
			return new Sha3Digest(256);
		case IHashAlgorithmTags.Sha3_384:
			return new Sha3Digest(384);
		case IHashAlgorithmTags.Sha3_512:
		case IHashAlgorithmTags.Sha3_512Old:
			return new Sha3Digest(512);
		case IHashAlgorithmTags.Md2:
			return new MD2Digest();
		case IHashAlgorithmTags.Md5:
			return new MD5Digest();
		case IHashAlgorithmTags.Ripemd160:
			return new RipeMD160Digest();
		case IHashAlgorithmTags.Tiger192:
			return new TigerDigest();
		default:
			throw new PgpException("cannot recognise digest");
		}
	}

	internal static ISigner CreateSigner(int keyAlgorithm, int hashAlgorithm, ICipherParameters keyParam) {
		switch (keyAlgorithm) {
		case IPublicKeyAlgorithmTags.RsaGeneral:
		case IPublicKeyAlgorithmTags.RsaSign:
			return new RsaDigestSigner(CreateDigest(hashAlgorithm));
		case IPublicKeyAlgorithmTags.Dsa:
			return new DsaDigestSigner(new DsaSigner(), CreateDigest(hashAlgorithm));
		case IPublicKeyAlgorithmTags.Ecdsa:
			return new DsaDigestSigner(new ECDsaSigner(), CreateDigest(hashAlgorithm));
		case IPublicKeyAlgorithmTags.EddsaLegacy:
			if (keyParam is Ed25519PrivateKeyParameters || keyParam is Ed25519PublicKeyParameters) {
				return new BcImplProvider.EdDsaSigner(new Ed25519Signer(), CreateDigest(hashAlgorithm));
			}
			return new BcImplProvider.EdDsaSigner(new Ed448Signer(new byte[0]), CreateDigest(hashAlgorithm));
		case IPublicKeyAlgorithmTags.Ed25519:
			return new BcImplProvider.EdDsaSigner(new Ed25519Signer(), CreateDigest(hashAlgorithm));
		case IPublicKeyAlgorithmTags.Ed448:
			return new BcImplProvider.EdDsaSigner(new Ed448Signer(new byte[0]), CreateDigest(hashAlgorithm));
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			return new BcImplProvider.MLDsaCompositeSigner(keyAlgorithm, CreatePQCSignatureDigest(keyAlgorithm, hashAlgorithm));
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			return new BcImplProvider.SlhDsaDigestSigner(keyAlgorithm, CreatePQCSignatureDigest(keyAlgorithm, hashAlgorithm));
		default:
			throw new PgpException("cannot recognise keyAlgorithm: " + keyAlgorithm);
		}
	}

	/// <summary>
	/// RFC 9980 sec. 5.3.1 and 6.2.1: a composite ML-DSA + EdDSA or an SLH-DSA signature MUST use a hash
	/// algorithm with a digest size of at least 256 bits, and a verifier MUST reject one that does not.
	/// </summary>
	internal static IDigest CreatePQCSignatureDigest(int keyAlgorithm, int hashAlgorithm) {
		IDigest digest = CreateDigest(hashAlgorithm);
		if (digest.GetDigestSize() < 32) {
			throw new PgpException("public key algorithm " + keyAlgorithm + " MUST use a hash algorithm with a digest size of at least 256 bits (RFC 9980), got hash algorithm " + hashAlgorithm);
		}
		return digest;
	}

	internal static IBlockCipher CreateBlockCipher(int encAlgorithm) {
		IBlockCipher engine;
		switch (encAlgorithm) {
		case ISymmetricKeyAlgorithmTags.Aes128:
		case ISymmetricKeyAlgorithmTags.Aes192:
		case ISymmetricKeyAlgorithmTags.Aes256:
			engine = AesEngine.NewInstance();
			break;
		case ISymmetricKeyAlgorithmTags.Camellia128:
		case ISymmetricKeyAlgorithmTags.Camellia192:
		case ISymmetricKeyAlgorithmTags.Camellia256:
			engine = new CamelliaEngine();
			break;
		case ISymmetricKeyAlgorithmTags.Blowfish:
			engine = new BlowfishEngine();
			break;
		case ISymmetricKeyAlgorithmTags.Cast5:
			engine = new Cast5Engine();
			break;
		case ISymmetricKeyAlgorithmTags.Des:
			engine = new DesEngine();
			break;
		case ISymmetricKeyAlgorithmTags.Idea:
			engine = new IdeaEngine();
			break;
		case ISymmetricKeyAlgorithmTags.Twofish:
			engine = new TwofishEngine();
			break;
		case ISymmetricKeyAlgorithmTags.TripleDes:
			engine = new DesEdeEngine();
			break;
		default:
			throw new PgpException("cannot recognise cipher");
		}
		return engine;
	}

	internal static IWrapper CreateWrapper(int encAlgorithm) {
		switch (encAlgorithm) {
		case ISymmetricKeyAlgorithmTags.Aes128:
		case ISymmetricKeyAlgorithmTags.Aes192:
		case ISymmetricKeyAlgorithmTags.Aes256:
			return new Rfc3394WrapEngine(AesEngine.NewInstance());
		case ISymmetricKeyAlgorithmTags.Camellia128:
		case ISymmetricKeyAlgorithmTags.Camellia192:
		case ISymmetricKeyAlgorithmTags.Camellia256:
			//RFC 5581 s3: Camellia may be used in any place in OpenPGP where a symmetric cipher
			//   is usable, and it is subject to the same usage requirements
			return new Rfc3394WrapEngine(new CamelliaEngine());
		default:
			throw new PgpException("unknown wrap algorithm: " + encAlgorithm);
		}
	}

	internal static IAsymmetricBlockCipher CreatePublicKeyCipher(int encAlgorithm) {
		IAsymmetricBlockCipher c;
		switch (encAlgorithm) {
		case IPublicKeyAlgorithmTags.RsaEncrypt:
		case IPublicKeyAlgorithmTags.RsaGeneral:
			c = new Pkcs1Encoding(new RsaBlindedEngine());
			break;
		case IPublicKeyAlgorithmTags.ElgamalEncrypt:
		case IPublicKeyAlgorithmTags.ElgamalGeneral:
			c = new Pkcs1Encoding(new ElGamalEngine());
			break;
		case IPublicKeyAlgorithmTags.Dsa:
			throw new PgpException("Can't use DSA for encryption.");
		case IPublicKeyAlgorithmTags.Ecdsa:
			throw new PgpException("Can't use ECDSA for encryption.");
		case IPublicKeyAlgorithmTags.Ecdh:
		case IPublicKeyAlgorithmTags.X25519:
		case IPublicKeyAlgorithmTags.X448:
			throw new PgpException("Not implemented.");
		default:
			throw new PgpException("unknown asymmetric algorithm: " + encAlgorithm);
		}
		return c;
	}

	/// <summary>
	/// The ML-DSA + EdDSA composite signature of RFC 9980 sec. 5.2: the message digest (RFC 9580 sec. 5.2.4) is
	/// signed independently with PureEdDSA (RFC 8032, empty context) and with the hedged pure ML-DSA (FIPS 204,
	/// empty context), and the signature is the EdDSA signature followed by the ML-DSA signature. Verification
	/// requires both component signatures to verify (sec. 5.2.3).
	/// </summary>
	internal partial class MLDsaCompositeSigner : ISigner {
		internal readonly int keyAlgorithm;

		internal readonly IDigest digest;

		internal readonly byte[] digBuf;

		internal readonly int eddsaSigLen;

		internal readonly int mldsaSigLen;

		internal ISigner eddsaSigner;

		internal MLDsaSigner mldsaSigner;

		internal MLDsaCompositeSigner(int keyAlgorithm, IDigest digest) {
			this.keyAlgorithm = keyAlgorithm;
			this.digest = digest;
			this.digBuf = new byte[digest.GetDigestSize()];
			this.eddsaSigLen = MLDsaCompositePublicBcpgKey.GetEdDSASignatureLength(keyAlgorithm);
			this.mldsaSigLen = MLDsaCompositePublicBcpgKey.GetMLDSASignatureLength(keyAlgorithm);
		}

		public virtual void Init(bool forSigning, ICipherParameters param) {
			SecureRandom random = null;
			if (param is ParametersWithRandom) {
				random = ((ParametersWithRandom)param).Random;
				param = ((ParametersWithRandom)param).Parameters;
			}
			if (!(param is BcPgpCompositeKeyParameters)) {
				throw new System.ArgumentException("ML-DSA + EdDSA composite signer requires BcPGPCompositeKeyParameters");
			}
			BcPgpCompositeKeyParameters comp = (BcPgpCompositeKeyParameters)param;
			AsymmetricKeyParameter eddsaKey = comp.TraditionalKey;
			AsymmetricKeyParameter mldsaKey = comp.PostQuantumKey;
			if (keyAlgorithm == IPublicKeyAlgorithmTags.MLDSA65_Ed25519) {
				if (!(eddsaKey is Ed25519PrivateKeyParameters || eddsaKey is Ed25519PublicKeyParameters)) {
					throw new System.ArgumentException("ML-DSA-65 + Ed25519 requires an Ed25519 component key");
				}
				eddsaSigner = new Ed25519Signer();
			}
			else {
				if (!(eddsaKey is Ed448PrivateKeyParameters || eddsaKey is Ed448PublicKeyParameters)) {
					throw new System.ArgumentException("ML-DSA-87 + Ed448 requires an Ed448 component key");
				}
				eddsaSigner = new Ed448Signer(new byte[0]);
			}
			if (!(mldsaKey is MLDsaKeyParameters) || ((MLDsaKeyParameters)mldsaKey).Parameters != BcPgpKeyConverter.GetMLDSAParameters(keyAlgorithm)) {
				throw new System.ArgumentException("ML-DSA component key does not match public key algorithm " + keyAlgorithm);
			}
			eddsaSigner.Init(forSigning, eddsaKey);
			mldsaSigner = new MLDsaSigner();
			if (forSigning) {
				// RFC 9980 sec. 5.1.2: the default hedged variant of ML-DSA.Sign
				mldsaSigner.Init(true, new ParametersWithRandom(mldsaKey, CryptoServicesRegistrar.GetSecureRandom(random)));
			}
			else {
				mldsaSigner.Init(false, mldsaKey);
			}
			digest.Reset();
		}

		public virtual void Update(byte b) {
			digest.Update(b);
		}

		public virtual void BlockUpdate(byte[] @in, int off, int len) {
			digest.BlockUpdate(@in, off, len);
		}

		public virtual byte[] GenerateSignature() {
			digest.DoFinal(digBuf, 0);
			eddsaSigner.BlockUpdate(digBuf, 0, digBuf.Length);
			byte[] eddsaSig = eddsaSigner.GenerateSignature();
			mldsaSigner.BlockUpdate(digBuf, 0, digBuf.Length);
			byte[] mldsaSig = mldsaSigner.GenerateSignature();
			if (eddsaSig.Length != eddsaSigLen || mldsaSig.Length != mldsaSigLen) {
				throw new CryptoException("unexpected component signature length");
			}
			return Arrays.Concatenate(eddsaSig, mldsaSig);
		}

		public virtual bool VerifySignature(byte[] signature) {
			digest.DoFinal(digBuf, 0);
			if (signature.Length != eddsaSigLen + mldsaSigLen) {
				Reset();
				return false;
			}
			byte[] eddsaSig = Arrays.CopyOfRange(signature, 0, eddsaSigLen);
			byte[] mldsaSig = Arrays.CopyOfRange(signature, eddsaSigLen, signature.Length);
			eddsaSigner.BlockUpdate(digBuf, 0, digBuf.Length);
			bool eddsaOk = eddsaSigner.VerifySignature(eddsaSig);
			mldsaSigner.BlockUpdate(digBuf, 0, digBuf.Length);
			bool mldsaOk = mldsaSigner.VerifySignature(mldsaSig);
			// RFC 9980 sec. 5.2.3: both component signatures MUST verify
			return eddsaOk & mldsaOk;
		}

		public virtual void Reset() {
			Arrays.Clear(digBuf);
			digest.Reset();
			if (eddsaSigner != null) {
				eddsaSigner.Reset();
			}
			if (mldsaSigner != null) {
				mldsaSigner.Reset();
			}
		}
	}

	/// <summary>
	/// The SLH-DSA signature of RFC 9980 sec. 6: the message digest (RFC 9580 sec. 5.2.4) is signed with the
	/// hedged pure variant of slh_sign (FIPS 205, empty context).
	/// </summary>
	internal partial class SlhDsaDigestSigner : ISigner {
		internal readonly int keyAlgorithm;

		internal readonly IDigest digest;

		internal readonly byte[] digBuf;

		internal readonly int sigLen;

		internal readonly SlhDsaSigner signer = new SlhDsaSigner();

		internal SlhDsaDigestSigner(int keyAlgorithm, IDigest digest) {
			this.keyAlgorithm = keyAlgorithm;
			this.digest = digest;
			this.digBuf = new byte[digest.GetDigestSize()];
			this.sigLen = SlhDsaPublicBcpgKey.GetSignatureLength(keyAlgorithm);
		}

		public virtual void Init(bool forSigning, ICipherParameters param) {
			SecureRandom random = null;
			ICipherParameters key = param;
			if (param is ParametersWithRandom) {
				random = ((ParametersWithRandom)param).Random;
				key = ((ParametersWithRandom)param).Parameters;
			}
			if (!(key is SlhDsaKeyParameters) || ((SlhDsaKeyParameters)key).Parameters != BcPgpKeyConverter.GetSLHDSAParameters(keyAlgorithm)) {
				throw new System.ArgumentException("SLH-DSA key does not match public key algorithm " + keyAlgorithm);
			}
			if (forSigning) {
				// RFC 9980 sec. 6.1.2: the default hedged variant of slh_sign
				signer.Init(true, new ParametersWithRandom(key, CryptoServicesRegistrar.GetSecureRandom(random)));
			}
			else {
				signer.Init(false, key);
			}
			digest.Reset();
		}

		public virtual void Update(byte b) {
			digest.Update(b);
		}

		public virtual void BlockUpdate(byte[] @in, int off, int len) {
			digest.BlockUpdate(@in, off, len);
		}

		public virtual byte[] GenerateSignature() {
			digest.DoFinal(digBuf, 0);
			byte[] sig = signer.GenerateSignature(digBuf);
			if (sig.Length != sigLen) {
				throw new CryptoException("unexpected SLH-DSA signature length");
			}
			return sig;
		}

		public virtual bool VerifySignature(byte[] signature) {
			digest.DoFinal(digBuf, 0);
			if (signature.Length != sigLen) {
				return false;
			}
			return signer.VerifySignature(digBuf, signature);
		}

		public virtual void Reset() {
			Arrays.Clear(digBuf);
			digest.Reset();
		}
	}

	internal partial class EdDsaSigner : ISigner {
		internal readonly ISigner signer;

		internal readonly IDigest digest;

		internal readonly byte[] digBuf;

		internal EdDsaSigner(ISigner signer, IDigest digest) {
			this.signer = signer;
			this.digest = digest;
			this.digBuf = new byte[digest.GetDigestSize()];
		}

		public virtual void Init(bool forSigning, ICipherParameters param) {
			this.signer.Init(forSigning, param);
			this.digest.Reset();
		}

		public virtual void Update(byte b) {
			this.digest.Update(b);
		}

		public virtual void BlockUpdate(byte[] @in, int off, int len) {
			this.digest.BlockUpdate(@in, off, len);
		}

		public virtual byte[] GenerateSignature() {
			digest.DoFinal(digBuf, 0);
			signer.BlockUpdate(digBuf, 0, digBuf.Length);
			return signer.GenerateSignature();
		}

		public virtual bool VerifySignature(byte[] signature) {
			digest.DoFinal(digBuf, 0);
			signer.BlockUpdate(digBuf, 0, digBuf.Length);
			return signer.VerifySignature(signature);
		}

		public virtual void Reset() {
			Arrays.Clear(digBuf);
			signer.Reset();
			digest.Reset();
		}
	}
}
