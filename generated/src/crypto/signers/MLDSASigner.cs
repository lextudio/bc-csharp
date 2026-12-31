namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using MLDsaEngine = Org.BouncyCastle.Crypto.Signers.MLDsa.MLDsaEngine;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using MLDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters;
using MLDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters;
using ParametersWithContext = Org.BouncyCastle.Crypto.Parameters.ParametersWithContext;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>ML-DSA (FIPS 204) signer/verifier.</summary>
/// <remarks>
/// <see cref="MLDsaSigner.VerifySignature"/> (and <see cref="MLDsaSigner.VerifyMuSignature"/>) return
/// <c>false</c> uniformly for a cryptographically wrong signature and for one that is
/// structurally malformed per FIPS 204 Algorithm 8 (wrong length, an out-of-order or duplicate
/// hint index, or a hint weight exceeding the parameter set's omega) - the two cases are not
/// distinguished, and neither ever throws for a decode failure. This differs from some other
/// implementations (e.g. the JDK's own SUN ML-DSA provider), which signal a decode failure
/// separately from a cryptographic mismatch; see
/// <see href="https://github.com/bcgit/bc-java/issues/2367">github #2367</see>.
/// </remarks>
public partial class MLDsaSigner : ISigner {
	private readonly MLDsaParameters expected;

	private readonly bool deterministic;

	/// <summary>
	/// A signer for one parameter set: signs with a fresh random value, or, deterministic, without one.
	/// </summary>
	public MLDsaSigner(MLDsaParameters parameters, bool deterministic) {
		if (parameters == null) {
			throw new System.ArgumentNullException(null, "parameters cannot be null");
		}
		if (parameters.IsPreHash != false) {
			throw new System.ArgumentException("parameters are not for MLDSASigner");
		}
		this.expected = parameters;
		this.deterministic = deterministic;
	}

	public MLDsaSigner() {
		this.expected = null;
		this.deterministic = true;
	}

	private SecureRandom Choose(MLDsaParameters parameters, SecureRandom given) {
		if (expected == null) {
			return given;
		}
		if (!expected.Name.Equals(parameters.Name)) {
			throw new System.ArgumentException("Mismatching key parameter set");
		}
		return deterministic ? null : CryptoServicesRegistrar.GetSecureRandom(given);
	}

	private static readonly byte[] EMPTY_CONTEXT = new byte[0];

	private MLDsaPublicKeyParameters pubKey;

	private MLDsaPrivateKeyParameters privKey;

	private SecureRandom random;

	private MLDsaEngine engine;

	private ShakeDigest msgDigest;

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
			engine.InitSign(privKey.Tr, false, ctx);
		}
		else {
			pubKey = (MLDsaPublicKeyParameters)param;
			privKey = null;
			random = null;
			parameters = pubKey.Parameters;
			Choose(parameters, null);
			engine = MLDsaEngine.GetInstance(parameters, null);
			this.t1 = pubKey.GetT1();
			this.rho = pubKey.GetRho();
			engine.InitVerify(rho, t1, false, ctx);
		}
		if (parameters.IsPreHash) {
			throw new System.ArgumentException("\"pure\" ml-dsa must use non pre-hash parameters");
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ML-DSA", parameters.ClassicalSecurityStrength, forSigning ? (ICipherParameters)privKey : (ICipherParameters)pubKey, forSigning));
		Reset();
	}

	public virtual void Update(byte b) {
		msgDigest.Update(b);
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		msgDigest.BlockUpdate(@in, off, len);
	}

	public virtual byte[] GenerateMu() {
		byte[] mu = engine.GenerateMu(msgDigest);
		Reset();
		return mu;
	}

	public virtual byte[] GenerateMuSignature(byte[] mu) {
		if (mu.Length != MLDsaEngine.CrhBytes) {
			throw new DataLengthException("mu value must be " + MLDsaEngine.CrhBytes + " bytes");
		}
		byte[] rnd = new byte[MLDsaEngine.RndBytes];
		if (random != null) {
			random.NextBytes(rnd);
		}
		msgDigest.Reset();
		byte[] sig = engine.GenerateSignature(mu, msgDigest, rho, k, t0, s1, s2, rnd);
		// rnd, with k and mu, gives the randomness of the signature
		Arrays.Clear(rnd);
		Reset();
		if (sig == null) {
			throw new CryptoException("ML-DSA signing failed: no valid signature in 1000 attempts");
		}
		return sig;
	}

	public virtual byte[] GenerateSignature() {
		byte[] rnd = new byte[MLDsaEngine.RndBytes];
		if (random != null) {
			random.NextBytes(rnd);
		}
		byte[] mu = engine.GenerateMu(msgDigest);
		byte[] sig = engine.GenerateSignature(mu, msgDigest, rho, k, t0, s1, s2, rnd);
		// rnd, with k and mu, gives the randomness of the signature
		Arrays.Clear(rnd);
		Reset();
		if (sig == null) {
			throw new CryptoException("ML-DSA signing failed: no valid signature in 1000 attempts");
		}
		return sig;
	}

	/// <summary>
	/// Compare a mu value with the mu of the message fed through update(): SHAKE256 over tr, the context
	/// and the message, which is what <see cref="MLDsaSigner.GenerateMu"/> returns on the signing side for the same key,
	/// context and message. The signer is reset afterwards, as it is after any other verification.
	/// </summary>
	/// <param name="mu">the candidate mu, 64 bytes.</param>
	/// <returns>true if mu is the message's mu under this key and context, false otherwise.</returns>
	/// <exception cref="DataLengthException">if mu is not 64 bytes long.</exception>
	public virtual bool VerifyMu(byte[] mu) {
		if (mu.Length != MLDsaEngine.CrhBytes) {
			Reset();
			throw new DataLengthException("mu value must be " + MLDsaEngine.CrhBytes + " bytes");
		}
		byte[] expected = engine.GenerateMu(msgDigest);
		Reset();
		return Arrays.ConstantTimeAreEqual(expected, mu);
	}

	public virtual bool VerifySignature(byte[] signature) {
		bool isTrue = engine.VerifyInternal(signature, signature.Length, msgDigest, rho, t1);
		Reset();
		return isTrue;
	}

	public virtual bool VerifyMuSignature(byte[] mu, byte[] signature) {
		if (mu.Length != MLDsaEngine.CrhBytes) {
			throw new DataLengthException("mu value must be " + MLDsaEngine.CrhBytes + " bytes");
		}
		msgDigest.Reset();
		bool isTrue = engine.VerifyInternalMuSignature(mu, signature, signature.Length, msgDigest, rho, t1);
		Reset();
		return isTrue;
	}

	public virtual void Reset() {
		msgDigest = engine.Shake256Digest;
	}

	// only used for validation testing
	protected virtual byte[] InternalGenerateSignature(byte[] message, byte[] random) {
		MLDsaEngine engine = MLDsaEngine.GetInstance(privKey.Parameters, this.random);
		engine.InitSign(privKey.Tr, false, null);
		return engine.SignInternal(message, message.Length, rho, k, t0, s1, s2, random);
	}

	// only used for validation testing
	protected virtual bool InternalVerifySignature(byte[] message, byte[] signature) {
		MLDsaEngine engine = MLDsaEngine.GetInstance(pubKey.Parameters, random);
		engine.InitVerify(rho, t1, false, null);
		ShakeDigest msgDigest = engine.Shake256Digest;
		msgDigest.BlockUpdate(message, 0, message.Length);
		return engine.VerifyInternal(signature, signature.Length, msgDigest, rho, t1);
	}
}
