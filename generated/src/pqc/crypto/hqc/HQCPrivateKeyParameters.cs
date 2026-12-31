namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// An HQC decapsulation key. Its encoding is dkKEM = seedKEM, the 32-byte seed from which the HQC
/// specification of 2026-10-12 derives the whole key pair (Section 3.7, Table 9); the expanded form
/// decapsulation works on - ekPKE, seedPKE.dk and sigma - is derived from it on first use and kept,
/// the caching the specification allows to offset the cost of re-deriving it on every decapsulation.
/// </summary>
public partial class HqcPrivateKeyParameters : HqcKeyParameters {
	private readonly byte[] seed;

	private byte[] expanded;

	/// <param name="params">the parameter set.</param>
	/// <param name="sk">the 32-byte seedKEM.</param>
	public HqcPrivateKeyParameters(HqcParameters @params, byte[] sk) : base(true, @params) {
		if (sk == null) {
			throw new System.ArgumentNullException(nameof(sk));
		}
		if (sk.Length != @params.SecretKeyBytes) {
			throw new System.ArgumentException("'sk' has invalid length");
		}
		this.seed = Arrays.Clone(sk);
	}

	internal HqcPrivateKeyParameters(HqcParameters @params, byte[] seed, byte[] expanded) : this(@params, seed) {
		this.expanded = Arrays.Clone(expanded);
	}

	/// <summary>Return the encapsulation key this decapsulation key pairs with, derived from the seed.</summary>
	/// <value>the matching public key parameters.</value>
	public virtual HqcPublicKeyParameters PublicKeyParameters {
		get {
			byte[] expanded = GetExpandedKey();
			return new HqcPublicKeyParameters(Parameters, Arrays.CopyOfRange(expanded, 0, Parameters.PublicKeyBytes));
		}
	}

	/// <returns>a copy of the 32-byte seedKEM.</returns>
	public virtual byte[] PrivateKey {
		get {
			return Arrays.Clone(this.seed);
		}
	}

	/// <value>the key's encoding, the 32-byte seedKEM.</value>
	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(this.seed);
		}
	}

	/// <summary>
	/// The expanded key ekPKE || seedPKE.dk || sigma, derived on first call and cached. Callers
	/// read it in place and must not modify it.
	/// </summary>
	internal virtual byte[] GetExpandedKey() {
		lock (this) {
			if (expanded == null) {
				expanded = Parameters.GetEngine().ExpandSecretKey(seed);
			}
			return expanded;
		}
	}
}
