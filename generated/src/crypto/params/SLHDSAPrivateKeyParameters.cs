namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SlhDsaPrivateKeyParameters : SlhDsaKeyParameters, Destroyable {
	internal readonly SlhDsaPrivateKeyParameters.SK sk;

	internal readonly SlhDsaPrivateKeyParameters.PK pk;

	private volatile bool destroyed;

	public SlhDsaPrivateKeyParameters(SlhDsaParameters parameters, byte[] skpkEncoded) : base(true, parameters) {
		int n = parameters.N;
		if (skpkEncoded.Length != 4 * n) {
			throw new System.ArgumentException("private key encoding does not match parameters");
		}
		this.sk = new SlhDsaPrivateKeyParameters.SK(Arrays.CopyOfRange(skpkEncoded, 0, n), Arrays.CopyOfRange(skpkEncoded, n, 2 * n));
		this.pk = new SlhDsaPrivateKeyParameters.PK(Arrays.CopyOfRange(skpkEncoded, 2 * n, 3 * n), Arrays.CopyOfRange(skpkEncoded, 3 * n, 4 * n));
	}

	public SlhDsaPrivateKeyParameters(SlhDsaParameters parameters, byte[] skSeed, byte[] prf, byte[] pkSeed, byte[] pkRoot) : base(true, parameters) {
		int n = parameters.N;
		CheckLength(skSeed, n, "skSeed");
		CheckLength(prf, n, "prf");
		CheckLength(pkSeed, n, "pkSeed");
		CheckLength(pkRoot, n, "pkRoot");
		this.sk = new SlhDsaPrivateKeyParameters.SK(Arrays.Clone(skSeed), Arrays.Clone(prf));
		this.pk = new SlhDsaPrivateKeyParameters.PK(Arrays.Clone(pkSeed), Arrays.Clone(pkRoot));
	}

	internal SlhDsaPrivateKeyParameters(SlhDsaParameters parameters, SlhDsaPrivateKeyParameters.SK sk, SlhDsaPrivateKeyParameters.PK pk) : base(true, parameters) {
		this.sk = sk;
		this.pk = pk;
	}

	public virtual byte[] Seed {
		get {
			return CloneWithCheck(sk.seed);
		}
	}

	public virtual byte[] Prf {
		get {
			return CloneWithCheck(sk.prf);
		}
	}

	public virtual byte[] PublicSeed {
		get {
			return CloneWithCheck(pk.seed);
		}
	}

	public virtual byte[] Root {
		get {
			return CloneWithCheck(pk.root);
		}
	}

	public virtual byte[] PublicKeyEncoded {
		get {
			return CloneWithCheck(Arrays.Concatenate(pk.seed, pk.root));
		}
	}

	public virtual byte[] Encoded {
		get {
			return CloneWithCheck(Arrays.Concatenate(new byte[][] { sk.seed, sk.prf, pk.seed, pk.root }));
		}
	}

	public virtual byte[] EncodedPublicKey {
		get {
			return CloneWithCheck(Arrays.Concatenate(pk.seed, pk.root));
		}
	}

	/// <summary>Zeroize the secret key material held by this object.</summary>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				Arrays.Clear(sk.seed);
				Arrays.Clear(sk.prf);
				Arrays.Clear(pk.seed);
				Arrays.Clear(pk.root);
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private static void CheckLength(byte[] value, int expectedLength, string name) {
		if (value == null) {
			throw new System.ArgumentNullException(null, "'" + name + "' cannot be null");
		}
		if (value.Length != expectedLength) {
			throw new System.ArgumentException("'" + name + "' has invalid length");
		}
	}

	private byte[] CloneWithCheck(byte[] fieldValue) {
		byte[] rv = Arrays.Clone(fieldValue);
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
		return rv;
	}

	internal partial class PK {
		internal readonly byte[] seed;

		internal readonly byte[] root;

		internal PK(byte[] seed, byte[] root) {
			this.seed = seed;
			this.root = root;
		}
	}

	internal partial class SK {
		internal readonly byte[] seed;

		internal readonly byte[] prf;

		internal SK(byte[] seed, byte[] prf) {
			this.seed = seed;
			this.prf = prf;
		}
	}
}
