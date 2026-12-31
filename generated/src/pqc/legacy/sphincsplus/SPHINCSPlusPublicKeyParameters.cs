namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SphincsPlusPublicKeyParameters : SphincsPlusKeyParameters {
	private readonly PK pk;

	public SphincsPlusPublicKeyParameters(SphincsPlusParameters parameters, byte[] pkValues) : base(false, parameters) {
		int n = parameters.GetN();
		if (pkValues.Length != 2 * n) {
			throw new System.ArgumentException("public key encoding does not match parameters");
		}
		this.pk = new PK(Arrays.CopyOfRange(pkValues, 0, n), Arrays.CopyOfRange(pkValues, n, 2 * n));
	}

	internal SphincsPlusPublicKeyParameters(SphincsPlusParameters parameters, PK pk) : base(false, parameters) {
		this.pk = pk;
	}

	public virtual byte[] Seed {
		get {
			return Arrays.Clone(pk.seed);
		}
	}

	public virtual byte[] Root {
		get {
			return Arrays.Clone(pk.root);
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Concatenate(pk.seed, pk.root);
		}
	}
}
