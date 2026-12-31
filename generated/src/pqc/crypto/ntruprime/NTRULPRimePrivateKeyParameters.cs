namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class NtruLPRimePrivateKeyParameters : NtruLPRimeKeyParameters {
	private readonly byte[] enca;

	private readonly byte[] pk;

	private readonly byte[] rho;

	private readonly byte[] hash;

	public NtruLPRimePrivateKeyParameters(NtruLPRimeParameters @params, byte[] enca, byte[] pk, byte[] rho, byte[] hash) : base(true, @params) {
		this.enca = Arrays.Clone(enca);
		this.pk = Arrays.Clone(pk);
		this.rho = Arrays.Clone(rho);
		this.hash = Arrays.Clone(hash);
	}

	public virtual byte[] Enca {
		get {
			return Arrays.Clone(enca);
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
			JavaSystem.Arraycopy(enca, 0, key, 0, enca.Length);
			JavaSystem.Arraycopy(pk, 0, key, enca.Length, pk.Length);
			JavaSystem.Arraycopy(rho, 0, key, enca.Length + pk.Length, rho.Length);
			JavaSystem.Arraycopy(hash, 0, key, enca.Length + pk.Length + rho.Length, hash.Length);
			return key;
		}
	}
}
