namespace Org.BouncyCastle.Math.Field;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

internal partial class GF2Polynomial : IPolynomial {
	protected readonly int[] exponents;

	internal GF2Polynomial(int[] exponents) {
		this.exponents = Arrays.Clone(exponents);
	}

	public virtual int Degree {
		get {
			return exponents[exponents.Length - 1];
		}
	}

	public virtual int[] ExponentsPresent {
		get {
			return Arrays.Clone(exponents);
		}
	}

	public override bool Equals(object obj) {
		if ((object)this == (object)obj) {
			return true;
		}
		if (!(obj is GF2Polynomial)) {
			return false;
		}
		GF2Polynomial other = (GF2Polynomial)obj;
		return Arrays.AreEqual(exponents, other.exponents);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(exponents);
	}
}
