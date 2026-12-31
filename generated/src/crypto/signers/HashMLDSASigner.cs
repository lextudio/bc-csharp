namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using MLDsaEngine = Org.BouncyCastle.Crypto.Signers.MLDsa.MLDsaEngine;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using MLDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters;
using MLDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters;
using ParametersWithContext = Org.BouncyCastle.Crypto.Parameters.ParametersWithContext;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>Pre-hash ("HashML-DSA" / "ExtHash") ML-DSA (FIPS 204) signer/verifier.</summary>
/// <remarks>
/// <para>
/// As with <see cref="MLDsaSigner"/>, <see cref="HashMLDsaSigner.VerifySignature"/> (and the externally-hashed
/// <see cref="HashMLDsaSigner.VerifySignature"/>) return <c>false</c> both for a
/// cryptographically wrong signature and for one that is structurally malformed per FIPS 204
/// Algorithm 8; only an incorrectly sized externally-supplied hash (the <c>hash</c> argument to
/// the two-argument overload) throws <c>IllegalArgumentException</c>. See
/// <see href="https://github.com/bcgit/bc-java/issues/2367">github #2367</see>.
/// </para>
/// <para>
/// By default the pre-hash function is the one named by the key's parameter set (SHA-512, the only
/// one with a HashML-DSA object identifier). <see cref="HashMLDsaSigner"/> allows any of the
/// other pre-hash functions FIPS 204 sec. 5.4 permits and ACVP tests; there are no object
/// identifiers for those signatures, so identifying them to a verifier is up to the caller.
/// </para>
/// </remarks>
public partial class HashMLDsaSigner : ISigner {
	private readonly MLDsaParameters expected;

	private readonly bool deterministic;

	/// <summary>
	/// A signer for one parameter set: signs with a fresh random value, or, deterministic, without one.
	/// </summary>
	public HashMLDsaSigner(MLDsaParameters parameters, bool deterministic) {
		if (parameters == null) {
			throw new System.ArgumentNullException(null, "parameters cannot be null");
		}
		if (parameters.IsPreHash != true) {
			throw new System.ArgumentException("parameters are not for HashMLDSASigner");
		}
		this.expected = parameters;
		this.deterministic = deterministic;
		this.preHashDigest = null;
		this.preHashOIDEncoding = null;
	}

	/// <summary>
	/// Create a signer whose pre-hash function is the one named by the parameter set of the
	/// key it is initialised with (SHA-512).
	/// </summary>
	public HashMLDsaSigner() {
		this.expected = null;
		this.deterministic = true;
		this.preHashDigest = null;
		this.preHashOIDEncoding = null;
	}

	/// <summary>
	/// Create a signer using the passed in pre-hash function, whatever the parameter set of the
	/// key it is initialised with. The digest must be one of SHA-224, SHA-256, SHA-384, SHA-512,
	/// SHA-512/224, SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 (256 bit output)
	/// or SHAKE256 (512 bit output). Its object identifier is absorbed into the signature as FIPS 204
	/// Algorithm 4 requires.
	/// </summary>
	/// <param name="preHashDigest">the digest to pre-hash the message with.</param>
	/// <remarks>
	/// <para>
	/// FIPS 204 sec. 5.4 requires the pre-hash function to provide at least the parameter set's
	/// classical security strength (128, 192 or 256 bits for ML-DSA-44, -65 and -87) against
	/// collision and second preimage attacks, so, for example, SHA-256 is only suitable with
	/// ML-DSA-44. This is not enforced here, as ACVP tests other pairings as well.
	/// </para>
	/// <para>
	/// The digest is used directly, not copied, so must not be shared with another user.
	/// </para><para>Throws <c>IllegalArgumentException</c> if the digest is not one of the above.</para>
	/// </remarks>
	public HashMLDsaSigner(IDigest preHashDigest) {
		this.expected = null;
		this.deterministic = true;
		if (preHashDigest == null) {
			throw new System.ArgumentNullException(null, "preHashDigest cannot be null");
		}
		this.preHashDigest = preHashDigest;
		this.preHashOIDEncoding = Utils.GetPreHashOIDEncoding(preHashDigest);
	}

	private SecureRandom Choose(MLDsaParameters parameters, SecureRandom given) {
		if (expected == null) {
			return given;
		}
		if (!expected.ParameterSet.Equals(parameters.ParameterSet)) {
			throw new System.ArgumentException("Mismatching key parameter set");
		}
		return deterministic ? null : CryptoServicesRegistrar.GetSecureRandom(given);
	}

	private static readonly byte[] EMPTY_CONTEXT = new byte[0];

	private MLDsaPublicKeyParameters pubKey;

	private MLDsaPrivateKeyParameters privKey;

	private SecureRandom random;

	private readonly IDigest preHashDigest;

	private readonly byte[] preHashOIDEncoding;

	private MLDsaEngine engine;

	private IDigest digest;

	private byte[] digestOIDEncoding;

	private byte[] rho;

	private byte[] k;

	private byte[] t0;

	private byte[] t1;

	private byte[] s1;

	private byte[] s2;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		byte[] ctx = EMPTY_CONTEXT;
		this.rho = this.k = this.t0 = this.t1 = this.s1 = this.s2 = null;
		if (param is ParametersWithContext) {
			ParametersWithContext withContext = (ParametersWithContext)param;
			ctx = withContext.Context;
			param = withContext.Parameters;
			if (ctx.Length > 255) {
				throw new System.ArgumentException("context too long");
			}
		}
		MLDsaParameters parameters;
		if (forSigning) {
			pubKey = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				privKey = (MLDsaPrivateKeyParameters)withRandom.Parameters;
				random = withRandom.Random;
			}
			else {
				privKey = (MLDsaPrivateKeyParameters)param;
				random = null;
			}
			parameters = privKey.Parameters;
			random = Choose(parameters, random);
			engine = MLDsaEngine.GetInstance(parameters, random);
			this.rho = privKey.Rho;
			this.t0 = privKey.T0;
			this.k = privKey.K;
			this.s1 = privKey.S1;
			this.s2 = privKey.S2;
			engine.InitSign(privKey.Tr, true, ctx);
		}
		else {
			pubKey = (MLDsaPublicKeyParameters)param;
			privKey = null;
			random = null;
			parameters = pubKey.Parameters;
			Choose(parameters, null);
			engine = MLDsaEngine.GetInstance(parameters, null);
			this.rho = pubKey.GetRho();
			this.t1 = pubKey.GetT1();
			engine.InitVerify(rho, t1, true, ctx);
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ML-DSA", parameters.ClassicalSecurityStrength, forSigning ? (ICipherParameters)privKey : (ICipherParameters)pubKey, forSigning));
		InitDigest(parameters);
	}

	private void InitDigest(MLDsaParameters parameters) {
		if (preHashDigest != null) {
			digest = preHashDigest;
			digest.Reset();
			digestOIDEncoding = preHashOIDEncoding;
		}
		else {
			digest = CreateDigest(parameters);
			digestOIDEncoding = Utils.GetPreHashOIDEncoding(digest);
		}
	}

	public virtual void Update(byte b) {
		digest.Update(b);
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		digest.BlockUpdate(@in, off, len);
	}

	public virtual byte[] GenerateSignature() {
		return GenerateSignatureFromMsgDigest(FinishPreHash());
	}

	public virtual bool VerifySignature(byte[] signature) {
		ShakeDigest msgDigest = FinishPreHash();
		return engine.VerifyInternal(signature, signature.Length, msgDigest, rho, t1);
	}

	/// <summary>
	/// Sign a message that has already been hashed externally. See FIPS 204 sec. 5.4
	/// (HashML-DSA): the caller supplies the digest of the message and the signer
	/// absorbs it together with the DER encoding of the digest algorithm's OID
	/// (the digest passed to the constructor, or else the one derived from the parameter
	/// set this signer was initialised with) into the mu computation, just as the
	/// streaming form would. The supplied hash must have been produced with that
	/// digest algorithm.
	/// </summary>
	/// <param name="hash">the digest of the message.</param>
	/// <returns>the ML-DSA signature.</returns>
	public virtual byte[] GenerateSignature(byte[] hash) {
		if (privKey == null) {
			throw new System.InvalidOperationException("HashMLDSASigner not initialised for signing");
		}
		if (hash == null) {
			throw new System.ArgumentNullException(null, "hash must not be null");
		}
		CheckHashLength(hash);
		return GenerateSignatureFromMsgDigest(BuildExternalMsgDigest(digestOIDEncoding, hash));
	}

	/// <summary>
	/// Verify a signature over a message that has already been hashed externally;
	/// companion to <see cref="HashMLDsaSigner.GenerateSignature"/>.
	/// </summary>
	/// <param name="hash">the digest of the message.</param>
	/// <param name="signature">the candidate signature.</param>
	/// <returns>true if the signature is valid.</returns>
	public virtual bool VerifySignature(byte[] hash, byte[] signature) {
		if (pubKey == null) {
			throw new System.InvalidOperationException("HashMLDSASigner not initialised for verification");
		}
		if (hash == null || signature == null) {
			throw new System.ArgumentNullException(null, "hash and signature must not be null");
		}
		CheckHashLength(hash);
		ShakeDigest msgDigest = BuildExternalMsgDigest(digestOIDEncoding, hash);
		return engine.VerifyInternal(signature, signature.Length, msgDigest, rho, t1);
	}

	private void CheckHashLength(byte[] hash) {
		int expected = digest.GetDigestSize();
		if (hash.Length != expected) {
			throw new System.ArgumentException("hash length wrong for " + digest.AlgorithmName + ": expected " + expected + " bytes, got " + hash.Length);
		}
	}

	/// <summary>reset the internal state</summary>
	public virtual void Reset() {
		digest.Reset();
	}

	private byte[] GenerateSignatureFromMsgDigest(ShakeDigest msgDigest) {
		byte[] rnd = new byte[MLDsaEngine.RndBytes];
		if (random != null) {
			random.NextBytes(rnd);
		}
		byte[] mu = engine.GenerateMu(msgDigest);
		byte[] sig = engine.GenerateSignature(mu, msgDigest, rho, k, t0, s1, s2, rnd);
		// rnd, with k and mu, gives the randomness of the signature
		Arrays.Clear(rnd);
		if (sig == null) {
			throw new CryptoException("ML-DSA signing failed: no valid signature in 1000 attempts");
		}
		return sig;
	}

	private ShakeDigest BuildExternalMsgDigest(byte[] hashOidEncoding, byte[] hash) {
		ShakeDigest msgDigest = engine.Shake256Digest;
		msgDigest.BlockUpdate(hashOidEncoding, 0, hashOidEncoding.Length);
		msgDigest.BlockUpdate(hash, 0, hash.Length);
		return msgDigest;
	}

	private ShakeDigest FinishPreHash() {
		byte[] hash = new byte[digest.GetDigestSize()];
		digest.DoFinal(hash, 0);
		return BuildExternalMsgDigest(digestOIDEncoding, hash);
	}

	//    TODO: these are probably no longer correct and also need to be marked as protected
	//    protected byte[] internalGenerateSignature(byte[] message, byte[] random)
	//    {
	//        MLDSAEngine engine = privKey.getParameters().getEngine(random);
	//
	//        return engine.signInternal(message, message.length, privKey.rho, privKey.k, privKey.t0, privKey.s1, privKey.s2, random);
	//    }
	//
	//    protected boolean internalVerifySignature(byte[] message, byte[] signature)
	//    {
	//        MLDSAEngine engine = pubKey.getParameters().getEngine(random);
	//
	//        return engine.verifyInternal(signature, signature.length, message, message.length, pubKey.rho, pubKey.t1);
	//    }
	private static IDigest CreateDigest(MLDsaParameters parameters) {
		switch (parameters.GetType()) {
		case MLDsaParameters.TypePure:
		case MLDsaParameters.TypeSha2_512:
			return new Sha512Digest();
		default:
			throw new System.ArgumentException("unknown parameters type");
		}
	}
}
