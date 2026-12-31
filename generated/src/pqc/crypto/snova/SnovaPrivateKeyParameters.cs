namespace Org.BouncyCastle.Pqc.Crypto.Snova;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// A SNOVA private key: the 16-byte public seed, the 32-byte private seed and the first 48 bytes of
/// SHAKE256 of the public key, 96 bytes for every parameter set, held with its public key when that is
/// known.
/// </summary>
public partial class SnovaPrivateKeyParameters : AsymmetricKeyParameter {
	private readonly byte[] privateKey;

	private readonly SnovaParameters parameters;

	// the public key, as given or once derived from the seeds
	private SnovaPublicKeyParameters publicKey;

	/// <summary>
	/// Base constructor, for a private key whose public key is derived from its seeds when it is asked
	/// for.
	/// </summary>
	/// <param name="parameters">the parameter set of the key.</param>
	/// <param name="privateKey">the 96-byte private key.</param>
	public SnovaPrivateKeyParameters(SnovaParameters parameters, byte[] privateKey) : this(parameters, privateKey, null) {
	}

	/// <summary>Constructor for a private key with its public key.</summary>
	/// <param name="parameters">the parameter set of the key.</param>
	/// <param name="privateKey">the 96-byte private key.</param>
	/// <param name="publicKey">
	/// the public key of the private key, or null to derive it from the private key's
	/// seeds when it is asked for.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the public key is of another parameter set, or does not hash to
	/// the private key's hash of its public key, or is not the public key the private key's seeds give.
	/// Checking the last takes as long as deriving the public key, about as long as generating a key pair.
	/// </remarks>
	public SnovaPrivateKeyParameters(SnovaParameters parameters, byte[] privateKey, SnovaPublicKeyParameters publicKey) : this(parameters, privateKey, publicKey, true) {
	}

	/// <summary>
	/// Key generation forms the private key from the public key it gives with it, so it leaves out the
	/// check of one against the other.
	/// </summary>
	internal SnovaPrivateKeyParameters(SnovaParameters parameters, byte[] privateKey, SnovaPublicKeyParameters publicKey, bool checkPublicKey) : base(true) {
		if (privateKey.Length != parameters.PrivateKeyLength) {
			throw new System.ArgumentException("'privateKey' has invalid length");
		}
		if (publicKey != null && checkPublicKey) {
			if (publicKey.Parameters != parameters) {
				throw new System.ArgumentException("'publicKey' is of another parameter set");
			}
			// the public key has to be the one whose hash the private key holds, and the one its seeds
			// give, which ties the private seed to it as well as the public seed. The hash, the cheaper
			// check, comes first.
			byte[] pk = publicKey.Encoded;
			if (!HoldsHashOf(privateKey, pk) || !Arrays.ConstantTimeAreEqual(SnovaKeyPairGenerator.DerivePublicKey(parameters, privateKey), pk)) {
				throw new System.ArgumentException("'publicKey' is not the public key of 'privateKey'");
			}
		}
		this.privateKey = Arrays.Clone(privateKey);
		this.parameters = parameters;
		this.publicKey = publicKey;
	}

	public virtual byte[] PrivateKey {
		get {
			return Arrays.Clone(privateKey);
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(privateKey);
		}
	}

	/// <summary>
	/// Return the public key of this private key: the one it was constructed with, or else the one its
	/// seeds give, which takes as long to derive as a key pair takes to generate.
	/// </summary>
	/// <value>the public key of this private key.</value>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if the public key the seeds give does not hash to the private key's
	/// hash of its public key, so that the private key is not one key generation forms.
	/// </remarks>
	public virtual SnovaPublicKeyParameters PublicKeyParameters {
		get {
			lock (this) {
				if (publicKey == null) {
					byte[] pk = SnovaKeyPairGenerator.DerivePublicKey(parameters, privateKey);
					if (!HoldsHashOf(privateKey, pk)) {
						throw new System.InvalidOperationException("'privateKey' does not hold the hash of the public key its seeds give");
					}
					publicKey = new SnovaPublicKeyParameters(parameters, pk);
				}
				return publicKey;
			}
		}
	}

	public virtual SnovaParameters Parameters {
		get {
			return parameters;
		}
	}

	// whether the private key holds the hash of the public key pk, after its two seeds
	private static bool HoldsHashOf(byte[] privateKey, byte[] pk) {
		byte[] pkHash = new byte[SnovaKeyPairGenerator.publicKeyHashLength];
		SnovaKeyPairGenerator.HashPublicKey(pk, pkHash, 0);
		int hashOff = SnovaKeyPairGenerator.publicSeedLength + SnovaKeyPairGenerator.privateSeedLength;
		return Arrays.ConstantTimeAreEqual(pkHash.Length, pkHash, 0, privateKey, hashOff);
	}
}
