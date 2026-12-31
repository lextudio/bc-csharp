namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SlhDsaPublicKeyParameters : SlhDsaKeyParameters {
	private readonly byte[] pkSeed;

	private readonly byte[] pkRoot;

	public SlhDsaPublicKeyParameters(SlhDsaParameters parameters, byte[] pkValues) : base(false, parameters) {
		int n = parameters.N;
		if (pkValues.Length != 2 * n) {
			throw new System.ArgumentException("public key encoding does not match parameters");
		}
		this.pkSeed = Arrays.CopyOfRange(pkValues, 0, n);
		this.pkRoot = Arrays.CopyOfRange(pkValues, n, 2 * n);
	}

	public virtual byte[] Seed {
		get {
			return Arrays.Clone(pkSeed);
		}
	}

	public virtual byte[] Root {
		get {
			return Arrays.Clone(pkRoot);
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Concatenate(pkSeed, pkRoot);
		}
	}
}
