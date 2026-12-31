namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SNtruPrimePrivateKeyParameters : SNtruPrimeKeyParameters {
	private readonly byte[] f;

	private readonly byte[] ginv;

	private readonly byte[] pk;

	private readonly byte[] rho;

	private readonly byte[] hash;

	public SNtruPrimePrivateKeyParameters(SNtruPrimeParameters @params, byte[] f, byte[] ginv, byte[] pk, byte[] rho, byte[] hash) : base(true, @params) {
		this.f = Arrays.Clone(f);
		this.ginv = Arrays.Clone(ginv);
		this.pk = Arrays.Clone(pk);
		this.rho = Arrays.Clone(rho);
		this.hash = Arrays.Clone(hash);
	}

	public virtual byte[] F {
		get {
			return Arrays.Clone(f);
		}
	}

	public virtual byte[] Ginv {
		get {
			return Arrays.Clone(ginv);
		}
	}

	public virtual byte[] Pk {
		get {
			return Arrays.Clone(pk);
		}
	}

	public virtual byte[] Rho {
		get {
			return Arrays.Clone(rho);
		}
	}

	public virtual byte[] Hash {
		get {
			return Arrays.Clone(hash);
		}
	}

	public virtual byte[] Encoded {
		get {
			byte[] key = new byte[Parameters.PrivateKeyBytes];
			JavaSystem.Arraycopy(f, 0, key, 0, f.Length);
			JavaSystem.Arraycopy(ginv, 0, key, f.Length, ginv.Length);
			JavaSystem.Arraycopy(pk, 0, key, f.Length + ginv.Length, pk.Length);
			JavaSystem.Arraycopy(rho, 0, key, f.Length + ginv.Length + pk.Length, rho.Length);
			JavaSystem.Arraycopy(hash, 0, key, f.Length + ginv.Length + pk.Length + rho.Length, hash.Length);
			return key;
		}
	}
}
