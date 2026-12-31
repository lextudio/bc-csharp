namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SphincsPlusPrivateKeyParameters : SphincsPlusKeyParameters {
	internal readonly SK sk;

	internal readonly PK pk;

	public SphincsPlusPrivateKeyParameters(SphincsPlusParameters parameters, byte[] skpkEncoded) : base(true, parameters) {
		int n = parameters.GetN();
		if (skpkEncoded.Length != 4 * n) {
			throw new System.ArgumentException("private key encoding does not match parameters");
		}
		this.sk = new SK(Arrays.CopyOfRange(skpkEncoded, 0, n), Arrays.CopyOfRange(skpkEncoded, n, 2 * n));
		this.pk = new PK(Arrays.CopyOfRange(skpkEncoded, 2 * n, 3 * n), Arrays.CopyOfRange(skpkEncoded, 3 * n, 4 * n));
	}

	public SphincsPlusPrivateKeyParameters(SphincsPlusParameters parameters, byte[] skSeed, byte[] prf, byte[] pkSeed, byte[] pkRoot) : base(true, parameters) {
		this.sk = new SK(skSeed, prf);
		this.pk = new PK(pkSeed, pkRoot);
	}

	internal SphincsPlusPrivateKeyParameters(SphincsPlusParameters parameters, SK sk, PK pk) : base(true, parameters) {
		this.sk = sk;
		this.pk = pk;
	}

	public virtual byte[] Seed {
		get {
			return Arrays.Clone(sk.seed);
		}
	}

	public virtual byte[] Prf {
		get {
			return Arrays.Clone(sk.prf);
		}
	}

	public virtual byte[] PublicSeed {
		get {
			return Arrays.Clone(pk.seed);
		}
	}

	public virtual byte[] Root {
		get {
			return Arrays.Clone(pk.root);
		}
	}

	public virtual byte[] PublicKey {
		get {
			return Arrays.Concatenate(pk.seed, pk.root);
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Concatenate(new byte[][] { sk.seed, sk.prf, pk.seed, pk.root });
		}
	}

	public virtual byte[] EncodedPublicKey {
		get {
			return Arrays.Concatenate(pk.seed, pk.root);
		}
	}
}
