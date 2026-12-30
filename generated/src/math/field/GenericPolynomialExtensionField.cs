namespace Org.BouncyCastle.Math.Field;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Integers = Org.BouncyCastle.Utilities.Integers;

internal partial class GenericPolynomialExtensionField : IPolynomialExtensionField {
	protected readonly IFiniteField subfield;

	protected readonly IPolynomial minimalPolynomial;

	internal GenericPolynomialExtensionField(IFiniteField subfield, IPolynomial polynomial) {
		this.subfield = subfield;
		this.minimalPolynomial = polynomial;
	}

	public virtual BigInteger Characteristic {
		get {
			return subfield.Characteristic;
		}
	}

	public virtual int Dimension {
		get {
			return subfield.Dimension * minimalPolynomial.Degree;
		}
	}

	public virtual IFiniteField Subfield {
		get {
			return subfield;
		}
	}

	public virtual int Degree {
		get {
			return minimalPolynomial.Degree;
		}
	}

	public virtual IPolynomial MinimalPolynomial {
		get {
			return minimalPolynomial;
		}
	}

	public override bool Equals(object obj) {
		if ((object)this == (object)obj) {
			return true;
		}
		if (!(obj is GenericPolynomialExtensionField)) {
			return false;
		}
		GenericPolynomialExtensionField other = (GenericPolynomialExtensionField)obj;
		return subfield.Equals(other.subfield) && minimalPolynomial.Equals(other.minimalPolynomial);
	}

	public override int GetHashCode() {
		return subfield.GetHashCode() ^ Integers.RotateLeft(minimalPolynomial.GetHashCode(), 16);
	}
}
