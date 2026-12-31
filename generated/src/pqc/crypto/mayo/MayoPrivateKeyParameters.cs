namespace Org.BouncyCastle.Pqc.Crypto.Mayo;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// A MAYO private key: the private seed seed_sk, csk_bytes long, held with its public key when that
/// is known.
/// </summary>
public partial class MayoPrivateKeyParameters : MayoKeyParameters {
	private readonly byte[] seed_sk;

	// the public key, as given or once derived from the seed
	private MayoPublicKeyParameters publicKey;

	/// <summary>
	/// Base constructor, for a private key whose public key is derived from its seed when it is asked
	/// for.
	/// </summary>
	/// <param name="params">the parameter set of the key.</param>
	/// <param name="seed_sk">the private seed.</param>
	public MayoPrivateKeyParameters(MayoParameters @params, byte[] seed_sk) : this(@params, seed_sk, null, false) {
	}

	/// <summary>Constructor for a private key with its public key.</summary>
	/// <param name="params">the parameter set of the key.</param>
	/// <param name="seed_sk">the private seed.</param>
	/// <param name="publicKey">
	/// the public key of the private key, or null to derive it from the seed when it
	/// is asked for.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the public key is of another parameter set, or is not the
	/// public key the seed gives. Checking the last takes as long as deriving the public key, about as
	/// long as generating a key pair.
	/// </remarks>
	public MayoPrivateKeyParameters(MayoParameters @params, byte[] seed_sk, MayoPublicKeyParameters publicKey) : this(@params, seed_sk, publicKey, true) {
	}

	/// <summary>
	/// Key generation derives the public key it gives with the private key from the seed, so it
	/// leaves out the check of one against the other.
	/// </summary>
	internal MayoPrivateKeyParameters(MayoParameters @params, byte[] seed_sk, MayoPublicKeyParameters publicKey, bool checkPublicKey) : base(true, @params) {
		if (seed_sk.Length != @params.CskBytes) {
			throw new System.ArgumentException("'seed_sk' has invalid length");
		}
		if (publicKey != null && checkPublicKey) {
			if (publicKey.Parameters != @params) {
				throw new System.ArgumentException("'publicKey' is of another parameter set");
			}
			if (!Arrays.ConstantTimeAreEqual(MayoKeyPairGenerator.DerivePublicKey(@params, seed_sk), publicKey.Encoded)) {
				throw new System.ArgumentException("'publicKey' is not the public key of 'seed_sk'");
			}
		}
		this.seed_sk = Arrays.Clone(seed_sk);
		this.publicKey = publicKey;
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(seed_sk);
		}
	}

	/// <summary>The private key's seed, the same bytes as <see cref="MayoPrivateKeyParameters.Encoded"/>.</summary>
	public virtual byte[] SeedSk {
		get {
			return Encoded;
		}
	}

	/// <summary>
	/// Return the public key of this private key: the one it was constructed with, or else the one
	/// its seed gives, which takes about as long to derive as a key pair takes to generate.
	/// </summary>
	/// <value>the public key of this private key.</value>
	public virtual MayoPublicKeyParameters PublicKeyParameters {
		get {
			lock (this) {
				if (publicKey == null) {
					MayoParameters @params = Parameters;
					publicKey = new MayoPublicKeyParameters(@params, MayoKeyPairGenerator.DerivePublicKey(@params, seed_sk));
				}
				return publicKey;
			}
		}
	}
}
