namespace Org.BouncyCastle.Math.Field;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

internal partial class PrimeField : IFiniteField {
	protected readonly BigInteger characteristic;

	internal PrimeField(BigInteger characteristic) {
		this.characteristic = characteristic;
	}

	public virtual BigInteger Characteristic {
		get {
			return characteristic;
		}
	}

	public virtual int Dimension {
		get {
			return 1;
		}
	}

	public override bool Equals(object obj) {
		if ((object)this == (object)obj) {
			return true;
		}
		if (!(obj is PrimeField)) {
			return false;
		}
		PrimeField other = (PrimeField)obj;
		return characteristic.Equals(other.characteristic);
	}

	public override int GetHashCode() {
		return characteristic.GetHashCode();
	}
}
