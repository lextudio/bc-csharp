namespace Org.BouncyCastle.Pqc.Crypto.Haetae;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Lightweight private key parameters for HAETAE. Wraps the raw encoded private
/// key bytes (the secret seed) produced by <see cref="HaetaeKeyPairGenerator"/> for
/// the parameter set carried on the superclass.
/// </summary>
public partial class HaetaePrivateKeyParameters : HaetaeKeyParameters {
	private readonly byte[] seed_sk;

	public HaetaePrivateKeyParameters(HaetaeParameters @params, byte[] seed_sk) : base(true, @params) {
		if (seed_sk.Length != @params.SecretKeyBytes) {
			throw new System.ArgumentException("'seed_sk' has invalid length");
		}
		this.seed_sk = Arrays.Clone(seed_sk);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(seed_sk);
		}
	}

	public virtual byte[] SeedSk {
		get {
			return Arrays.Clone(seed_sk);
		}
	}
}
