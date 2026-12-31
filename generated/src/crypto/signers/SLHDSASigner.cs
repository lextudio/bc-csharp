namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithContext = Org.BouncyCastle.Crypto.Parameters.ParametersWithContext;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SlhDsaEngine = Org.BouncyCastle.Crypto.Signers.SlhDsa.SlhDsaEngine;
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;
using SlhDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPrivateKeyParameters;
using SlhDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPublicKeyParameters;

/// <summary>SLH-DSA signer.</summary>
/// <remarks>
/// This version is based on the 3rd submission with deference to the updated reference
/// implementation on github as at November 9th 2021. This version includes the changes
/// for the countermeasure for the long-message second preimage attack - see
/// "https://github.com/sphincs/sphincsplus/commit/61cd2695c6f984b4f4d6ed675378ed9a486cbede"
/// for further details.
/// </remarks>
public partial class SlhDsaSigner : IMessageSigner, ISigner {
	private readonly SlhDsaParameters expected;

	private readonly bool deterministic;

	private readonly ByteArrayOutputStream buffer = new ByteArrayOutputStream();

	public virtual void Update(byte b) {
		buffer.Write((sbyte)b);
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		buffer.Write(@in, off, len);
	}

	public virtual byte[] GenerateSignature() {
		byte[] message = buffer.ToByteArray();
		Reset();
		return GenerateSignature(message);
	}

	public virtual bool VerifySignature(byte[] signature) {
		byte[] message = buffer.ToByteArray();
		Reset();
		return VerifySignature(message, signature);
	}

	public virtual void Reset() {
		buffer.Reset();
	}

	/// <summary>
	/// A signer for one parameter set: signs with a fresh random value, or, deterministic, without one.
	/// </summary>
	public SlhDsaSigner(SlhDsaParameters parameters, bool deterministic) {
		if (parameters == null) {
			throw new System.ArgumentNullException(null, "parameters cannot be null");
		}
		if (parameters.IsPreHash != false) {
			throw new System.ArgumentException("parameters are not for SLHDSASigner");
		}
		this.expected = parameters;
		this.deterministic = deterministic;
	}

	/// <summary>Base constructor.</summary>
	public SlhDsaSigner() {
		this.expected = null;
		this.deterministic = true;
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

	private static readonly byte[] DEFAULT_PREFIX = new byte[] { 0, 0 };

	private byte[] msgPrefix;

	private byte[] optRand;

	private SlhDsaPublicKeyParameters pubKey;

	private SlhDsaPrivateKeyParameters privKey;

	private SecureRandom random;

	private byte[] pkSeed;

	private byte[] pkRoot;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		Reset();
		if (param is ParametersWithContext) {
			ParametersWithContext withContext = (ParametersWithContext)param;
			param = withContext.Parameters;
			int ctxLength = withContext.ContextLength;
			if (ctxLength > 255) {
				throw new System.ArgumentException("context too long");
			}
			msgPrefix = new byte[2 + ctxLength];
			msgPrefix[0] = 0;
			msgPrefix[1] = (byte)ctxLength;
			withContext.CopyContextTo(msgPrefix, 2, ctxLength);
		}
		else {
			msgPrefix = DEFAULT_PREFIX;
		}
		SlhDsaParameters parameters;
		if (forSigning) {
			pubKey = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				privKey = (SlhDsaPrivateKeyParameters)withRandom.Parameters;
				random = withRandom.Random;
			}
			else {
				privKey = (SlhDsaPrivateKeyParameters)param;
				random = null;
			}
			pkSeed = privKey.PublicSeed;
			pkRoot = privKey.Root;
			parameters = privKey.Parameters;
			random = Choose(parameters, random);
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
		if (parameters.IsPreHash) {
			throw new System.ArgumentException("\"pure\" slh-dsa must use non pre-hash parameters");
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("SLH-DSA", parameters.ClassicalSecurityStrength, forSigning ? (ICipherParameters)privKey : (ICipherParameters)pubKey, forSigning));
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		if (privKey == null) {
			throw new System.InvalidOperationException("SLHDSASigner not initialised for signature generation.");
		}
		if (random != null) {
			random.NextBytes(optRand);
		}
		else {
			JavaSystem.Arraycopy(privKey.PublicSeed, 0, optRand, 0, optRand.Length);
		}
		byte[] sig = ImplGenerateSignature(msgPrefix, message, optRand);
		Arrays.Clear(optRand);
		return sig;
	}

	// Equivalent to slh_verify_internal from specs
	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		if (pubKey == null) {
			throw new System.InvalidOperationException("SLHDSASigner not initialised for verification");
		}
		return SlhDsaEngine.InternalVerifySignature(pubKey.Parameters, pkSeed, pkRoot, msgPrefix, message, signature);
	}

	protected virtual bool InternalVerifySignature(byte[] message, byte[] signature) {
		return SlhDsaEngine.InternalVerifySignature(pubKey.Parameters, pkSeed, pkRoot, null, message, signature);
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
}
