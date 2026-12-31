namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SNtruPrimePublicKeyParameters : SNtruPrimeKeyParameters {
	private readonly byte[] encH;

	public SNtruPrimePublicKeyParameters(SNtruPrimeParameters @params, byte[] encH) : base(false, @params) {
		if (encH.Length != @params.PublicKeyBytes) {
			throw new System.ArgumentException("'encH' has invalid length");
		}
		this.encH = Arrays.Clone(encH);
	}

	internal virtual byte[] GetEncH() {
		return encH;
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(encH);
		}
	}
}
