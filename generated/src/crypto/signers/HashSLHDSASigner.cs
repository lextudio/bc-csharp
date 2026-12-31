namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithContext = Org.BouncyCastle.Crypto.Parameters.ParametersWithContext;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;
using SlhDsaEngine = Org.BouncyCastle.Crypto.Signers.SlhDsa.SlhDsaEngine;
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;
using SlhDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPrivateKeyParameters;
using SlhDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPublicKeyParameters;

/// <summary>Pre-hash ("HashSLH-DSA") SLH-DSA (FIPS 205) signer/verifier.</summary>
/// <remarks>
/// <para>
/// By default the pre-hash function is the one named by the key's parameter set (SHA-256, SHA-512,
/// SHAKE128 or SHAKE256, the ones with HashSLH-DSA object identifiers). <see cref="HashSlhDsaSigner"/>
/// allows any of the other pre-hash functions FIPS 205 sec. 10.2 permits and ACVP tests; there are no
/// object identifiers for those signatures, so identifying them to a verifier is up to the caller.
/// </para>
/// <para>
/// As well as the streaming <see cref="ISigner"/> API, <see cref="HashSlhDsaSigner.GenerateSignature"/> and
/// <see cref="HashSlhDsaSigner.VerifySignature"/> accept a hash of the message computed elsewhere.
/// </para>
/// </remarks>
public partial class HashSlhDsaSigner : ISigner {
	private readonly SlhDsaParameters expected;

	private readonly bool deterministic;

	/// <summary>
	/// A signer for one parameter set: signs with a fresh random value, or, deterministic, without one.
	/// </summary>
	public HashSlhDsaSigner(SlhDsaParameters parameters, bool deterministic) {
		if (parameters == null) {
			throw new System.ArgumentNullException(null, "parameters cannot be null");
		}
		if (parameters.IsPreHash != true) {
			throw new System.ArgumentException("parameters are not for HashSLHDSASigner");
		}
		this.expected = parameters;
		this.deterministic = deterministic;
		this.preHashDigest = null;
		this.preHashOIDEncoding = null;
	}

	/// <summary>
	/// Create a signer whose pre-hash function is the one named by the parameter set of the
	/// key it is initialised with.
	/// </summary>
	public HashSlhDsaSigner() {
		this.expected = null;
		this.deterministic = true;
		this.preHashDigest = null;
		this.preHashOIDEncoding = null;
	}

	/// <summary>
	/// Create a signer using the passed in pre-hash function, whatever the parameter set of the
	/// key it is initialised with. The digest must be one of SHA-224, SHA-256, SHA-384, SHA-512,
	/// SHA-512/224, SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 (256 bit output)
	/// or SHAKE256 (512 bit output). Its object identifier is absorbed into the signature as FIPS 205
	/// Algorithm 23 requires.
	/// </summary>
	/// <param name="preHashDigest">the digest to pre-hash the message with.</param>
	/// <remarks>
	/// <para>
	/// FIPS 205 sec. 10.2 requires the pre-hash function to provide at least 8n bits of classical
	/// security strength (128, 192 or 256 bits for the 128, 192 and 256 parameter sets) against
	/// collision and second preimage attacks, so, for example, SHA-256 is only suitable with the
	/// 128 bit parameter sets. This is not enforced here, as ACVP tests other pairings as well.
	/// </para>
	/// <para>
	/// The digest is used directly, not copied, so must not be shared with another user.
	/// </para><para>Throws <c>IllegalArgumentException</c> if the digest is not one of the above.</para>
	/// </remarks>
	public HashSlhDsaSigner(IDigest preHashDigest) {
		this.expected = null;
		this.deterministic = true;
		if (preHashDigest == null) {
			throw new System.ArgumentNullException(null, "preHashDigest cannot be null");
		}
		this.preHashDigest = preHashDigest;
		this.preHashOIDEncoding = Utils.GetPreHashOIDEncoding(preHashDigest);
	}

	private SecureRandom Choose(SlhDsaParameters parameters, SecureRandom given) {
		if (expected == null) {
			return given;
		}
		if (!expected.Name.Equals(parameters.Name)) {
			throw new System.ArgumentException("Mismatching key parameter set");
		}
		return deterministic ? null : CryptoServicesRegistrar.GetSecureRandom(given);
	}

	private readonly IDigest preHashDigest;

	private readonly byte[] preHashOIDEncoding;

	private byte[] msgPrefix;

	private byte[] optRand;

	private SlhDsaPublicKeyParameters pubKey;

	private SlhDsaPrivateKeyParameters privKey;

	private SecureRandom random;

	private IDigest digest;

	private byte[] pkSeed;

	private byte[] pkRoot;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		ParametersWithContext withContext = null;
		if (param is ParametersWithContext) {
			withContext = (ParametersWithContext)param;
			param = ((ParametersWithContext)param).Parameters;
			if (withContext.ContextLength > 255) {
				throw new System.ArgumentException("context too long");
			}
		}
		SlhDsaParameters parameters;
		if (forSigning) {
			pubKey = null;
			if (param is ParametersWithRandom) {
				privKey = ((SlhDsaPrivateKeyParameters)((ParametersWithRandom)param).Parameters);
				random = ((ParametersWithRandom)param).Random;
			}
			else {
				privKey = (SlhDsaPrivateKeyParameters)param;
				random = null;
			}
			parameters = privKey.Parameters;
			random = Choose(parameters, random);
			pkSeed = privKey.PublicSeed;
			pkRoot = privKey.Root;
			// generate randomizer
			optRand = new byte[parameters.N];
		}
		else {
			pubKey = (SlhDsaPublicKeyParameters)param;
			privKey = null;
			random = null;
			pkSeed = pubKey.GetSeed();
			pkRoot = pubKey.GetRoot();
			parameters = pubKey.Parameters;
			Choose(parameters, null);
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("SLH-DSA", parameters.ClassicalSecurityStrength, forSigning ? (ICipherParameters)privKey : (ICipherParameters)pubKey, forSigning));
		InitDigest(parameters, withContext);
	}

	private void InitDigest(SlhDsaParameters parameters, ParametersWithContext withContext) {
		byte[] digestOIDEncoding;
		if (preHashDigest != null) {
			digest = preHashDigest;
			digest.Reset();
			digestOIDEncoding = preHashOIDEncoding;
		}
		else {
			digest = CreateDigest(parameters);
			digestOIDEncoding = Utils.GetPreHashOIDEncoding(digest);
		}
		int ctxLength = withContext == null ? 0 : withContext.ContextLength;
		msgPrefix = new byte[2 + ctxLength + digestOIDEncoding.Length];
		msgPrefix[0] = 1;
		msgPrefix[1] = (byte)ctxLength;
		if (withContext != null) {
			withContext.CopyContextTo(msgPrefix, 2, ctxLength);
		}
		JavaSystem.Arraycopy(digestOIDEncoding, 0, msgPrefix, 2 + ctxLength, digestOIDEncoding.Length);
	}

	public virtual void Update(byte b) {
		digest.Update(b);
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		digest.BlockUpdate(@in, off, len);
	}

	public virtual byte[] GenerateSignature() {
		if (privKey == null) {
			throw new System.InvalidOperationException("HashSLHDSASigner not initialised for signature generation.");
		}
		return GenerateSignatureFromHash(FinishPreHash());
	}

	public virtual bool VerifySignature(byte[] signature) {
		if (pubKey == null) {
			throw new System.InvalidOperationException("HashSLHDSASigner not initialised for verification");
		}
		return VerifySignatureFromHash(FinishPreHash(), signature);
	}

	/// <summary>
	/// Sign a message that has already been hashed externally (FIPS 205 Algorithm 23 with PH_M
	/// supplied by the caller). The hash must have been produced with the pre-hash function this
	/// signer uses: the digest passed to the constructor, or else the one named by the parameter
	/// set of the key it was initialised with.
	/// </summary>
	/// <param name="hash">the digest of the message.</param>
	/// <returns>the SLH-DSA signature.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the hash is the wrong length for the pre-hash function.
	/// </remarks>
	public virtual byte[] GenerateSignature(byte[] hash) {
		if (privKey == null) {
			throw new System.InvalidOperationException("HashSLHDSASigner not initialised for signature generation.");
		}
		if (hash == null) {
			throw new System.ArgumentNullException(null, "hash must not be null");
		}
		CheckHashLength(hash);
		return GenerateSignatureFromHash(hash);
	}

	/// <summary>
	/// Verify a signature over a message that has already been hashed externally; companion to
	/// <see cref="HashSlhDsaSigner.GenerateSignature"/>.
	/// </summary>
	/// <param name="hash">the digest of the message.</param>
	/// <param name="signature">the candidate signature.</param>
	/// <returns>true if the signature is valid.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the hash is the wrong length for the pre-hash function.
	/// </remarks>
	public virtual bool VerifySignature(byte[] hash, byte[] signature) {
		if (pubKey == null) {
			throw new System.InvalidOperationException("HashSLHDSASigner not initialised for verification");
		}
		if (hash == null || signature == null) {
			throw new System.ArgumentNullException(null, "hash and signature must not be null");
		}
		CheckHashLength(hash);
		return VerifySignatureFromHash(hash, signature);
	}

	private void CheckHashLength(byte[] hash) {
		int expected = digest.GetDigestSize();
		if (hash.Length != expected) {
			throw new System.ArgumentException("hash length wrong for " + digest.AlgorithmName + ": expected " + expected + " bytes, got " + hash.Length);
		}
	}

	private byte[] FinishPreHash() {
		byte[] hash = new byte[digest.GetDigestSize()];
		digest.DoFinal(hash, 0);
		return hash;
	}

	private byte[] GenerateSignatureFromHash(byte[] hash) {
		if (random != null) {
			random.NextBytes(optRand);
		}
		else {
			JavaSystem.Arraycopy(privKey.PublicSeed, 0, optRand, 0, optRand.Length);
		}
		byte[] sig = ImplGenerateSignature(msgPrefix, hash, optRand);
		Arrays.Clear(optRand);
		return sig;
	}

	private bool VerifySignatureFromHash(byte[] hash, byte[] signature) {
		return SlhDsaEngine.InternalVerifySignature(pubKey.Parameters, pkSeed, pkRoot, msgPrefix, hash, signature);
	}

	public virtual void Reset() {
		digest.Reset();
	}

	protected virtual byte[] InternalGenerateSignature(byte[] message, byte[] optRand) {
		return ImplGenerateSignature(null, message, optRand);
	}

	private byte[] ImplGenerateSignature(byte[] prefix, byte[] message, byte[] optRand) {
		byte[] skSeed = privKey.GetSeed();
		byte[] skPrf = privKey.Prf;
		try {
			return SlhDsaEngine.InternalGenerateSignature(privKey.Parameters, skSeed, skPrf, pkSeed, pkRoot, prefix, message, optRand);
		}
		finally {
			Arrays.Clear(skSeed);
			Arrays.Clear(skPrf);
		}
	}

	protected virtual bool InternalVerifySignature(byte[] message, byte[] signature) {
		return SlhDsaEngine.InternalVerifySignature(pubKey.Parameters, pkSeed, pkRoot, null, message, signature);
	}

	private static IDigest CreateDigest(SlhDsaParameters parameters) {
		switch (parameters.GetType()) {
		case SlhDsaParameters.TYPE_PURE:
			string name = parameters.Name;
			if (name.StartsWithOrdinal("SLH-DSA-SHA2")) {
				if (SlhDsaParameters.slh_dsa_sha2_128f == parameters || SlhDsaParameters.slh_dsa_sha2_128s == parameters) {
					return Sha256Digest.NewInstance();
				}
				else {
					return new Sha512Digest();
				}
			}
			else {
				if (SlhDsaParameters.slh_dsa_shake_128f == parameters || SlhDsaParameters.slh_dsa_shake_128s == parameters) {
					return new ShakeDigest(128);
				}
				else {
					return new ShakeDigest(256);
				}
			}
		case SlhDsaParameters.TypeSha2_256:
			return Sha256Digest.NewInstance();
		case SlhDsaParameters.TYPE_SHA2_512:
			return new Sha512Digest();
		case SlhDsaParameters.TypeShake128:
			return new ShakeDigest(128);
		case SlhDsaParameters.TypeShake256:
			return new ShakeDigest(256);
		default:
			throw new System.ArgumentException("unknown parameters type");
		}
	}
}
