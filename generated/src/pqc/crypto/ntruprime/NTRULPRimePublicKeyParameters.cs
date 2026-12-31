namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class NtruLPRimePublicKeyParameters : NtruLPRimeKeyParameters {
	private readonly byte[] seed;

	private readonly byte[] roundEncA;

	public NtruLPRimePublicKeyParameters(NtruLPRimeParameters @params, byte[] encoding) : base(false, @params) {
		if (encoding.Length != @params.PublicKeyBytes) {
			throw new System.ArgumentException("'encoding' has invalid length");
		}
		this.seed = Arrays.CopyOfRange(encoding, 0, 32);
		this.roundEncA = Arrays.CopyOfRange(encoding, seed.Length, encoding.Length);
	}

	internal NtruLPRimePublicKeyParameters(NtruLPRimeParameters @params, byte[] seed, byte[] roundEncA) : base(false, @params) {
		this.seed = Arrays.Clone(seed);
		this.roundEncA = Arrays.Clone(roundEncA);
	}

	internal virtual byte[] GetSeed() {
		return seed;
	}

	internal virtual byte[] GetRoundEncA() {
		return roundEncA;
	}

	public virtual byte[] Encoded {
		get {
			byte[] key = new byte[Parameters.PublicKeyBytes];
			JavaSystem.Arraycopy(seed, 0, key, 0, seed.Length);
			JavaSystem.Arraycopy(roundEncA, 0, key, seed.Length, roundEncA.Length);
			return key;
		}
	}
}
