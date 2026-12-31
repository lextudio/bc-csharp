namespace Org.BouncyCastle.Math.EC.Custom.Djb;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;

public partial class Curve25519FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = Nat256.ToBigInteger((uint[])(object)(Curve25519Field.P));

	// Calculated as ECConstants.TWO.modPow(Q.shiftRight(2), Q)
	private static readonly int[] PRECOMP_POW2 = new int[] { 0x4a0ea0b0, unchecked((int)0xc4ee1b27), unchecked((int)0xad2fe478), 0x2f431806, 0x3dfbd7a7, 0x2b4d0099, 0x4fc1df0b, 0x2b832480 };

	protected internal int[] x;

	public Curve25519FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for Curve25519FieldElement");
		}
		this.x = Curve25519Field.FromBigInteger(x);
	}

	public Curve25519FieldElement() {
		this.x = ((int[])(object)Nat256.Create());
	}

	protected internal Curve25519FieldElement(int[] x) {
		this.x = x;
	}

	public override bool IsZero {
		get {
			return Nat256.IsZero(x);
		}
	}

	public override bool IsOne {
		get {
			return Nat256.IsOne((uint[])(object)(x));
		}
	}

	public override bool TestBitZero() {
		return unchecked((int)(Nat256.GetBit((uint[])(object)(x), 0))) == 1;
	}

	public override BigInteger ToBigInteger() {
		return Nat256.ToBigInteger((uint[])(object)(x));
	}

	public override string FieldName {
		get {
			return "Curve25519Field";
		}
	}

	public override int FieldSize {
		get {
			return Q.BitLength();
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		Curve25519Field.Add(x, ((Curve25519FieldElement)b).x, z);
		return new Curve25519FieldElement(z);
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat256.Create());
		Curve25519Field.AddOne(x, z);
		return new Curve25519FieldElement(z);
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		Curve25519Field.Subtract(x, ((Curve25519FieldElement)b).x, z);
		return new Curve25519FieldElement(z);
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		Curve25519Field.Multiply(x, ((Curve25519FieldElement)b).x, z);
		return new Curve25519FieldElement(z);
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat256.Create());
		Curve25519Field.Inv(((Curve25519FieldElement)b).x, z);
		Curve25519Field.Multiply(z, x, z);
		return new Curve25519FieldElement(z);
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat256.Create());
		Curve25519Field.Negate(x, z);
		return new Curve25519FieldElement(z);
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat256.Create());
		Curve25519Field.Square(x, z);
		return new Curve25519FieldElement(z);
	}

	public override ECFieldElement Invert() {
		//        return new Curve25519FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat256.Create());
		Curve25519Field.Inv(x, z);
		return new Curve25519FieldElement(z);
	}

	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		/*
		 * Q == 8m + 5, so we use Pocklington's method for this case.
		 *
		 * First, raise this element to the exponent 2^252 - 2^1 (i.e. m + 1)
		 *
		 * Breaking up the exponent's binary representation into "repunits", we get:
		 * { 251 1s } { 1 0s }
		 *
		 * Therefore we need an addition chain containing 251 (the lengths of the repunits)
		 * We use: 1, 2, 3, 4, 7, 11, 15, 30, 60, 120, 131, [251]
		 */
		int[] x1 = this.x;
		if (Nat256.IsZero(x1) || Nat256.IsOne((uint[])(object)(x1))) {
			return this;
		}
		int[] x2 = ((int[])(object)Nat256.Create());
		Curve25519Field.Square(x1, x2);
		Curve25519Field.Multiply(x2, x1, x2);
		int[] x3 = x2;
		Curve25519Field.Square(x2, x3);
		Curve25519Field.Multiply(x3, x1, x3);
		int[] x4 = ((int[])(object)Nat256.Create());
		Curve25519Field.Square(x3, x4);
		Curve25519Field.Multiply(x4, x1, x4);
		int[] x7 = ((int[])(object)Nat256.Create());
		Curve25519Field.SquareN(x4, 3, x7);
		Curve25519Field.Multiply(x7, x3, x7);
		int[] x11 = x3;
		Curve25519Field.SquareN(x7, 4, x11);
		Curve25519Field.Multiply(x11, x4, x11);
		int[] x15 = x7;
		Curve25519Field.SquareN(x11, 4, x15);
		Curve25519Field.Multiply(x15, x4, x15);
		int[] x30 = x4;
		Curve25519Field.SquareN(x15, 15, x30);
		Curve25519Field.Multiply(x30, x15, x30);
		int[] x60 = x15;
		Curve25519Field.SquareN(x30, 30, x60);
		Curve25519Field.Multiply(x60, x30, x60);
		int[] x120 = x30;
		Curve25519Field.SquareN(x60, 60, x120);
		Curve25519Field.Multiply(x120, x60, x120);
		int[] x131 = x60;
		Curve25519Field.SquareN(x120, 11, x131);
		Curve25519Field.Multiply(x131, x11, x131);
		int[] x251 = x11;
		Curve25519Field.SquareN(x131, 120, x251);
		Curve25519Field.Multiply(x251, x120, x251);
		int[] t1 = x251;
		Curve25519Field.Square(t1, t1);
		int[] t2 = x120;
		Curve25519Field.Square(t1, t2);
		if (Nat256.Eq((uint[])(object)(x1), (uint[])(object)(t2))) {
			return new Curve25519FieldElement(t1);
		}
		/*
		 * If the first guess is incorrect, we multiply by a precomputed power of 2 to get the second guess,
		 * which is ((4x)^(m + 1))/2 mod Q
		 */
		Curve25519Field.Multiply(t1, PRECOMP_POW2, t1);
		Curve25519Field.Square(t1, t2);
		if (Nat256.Eq((uint[])(object)(x1), (uint[])(object)(t2))) {
			return new Curve25519FieldElement(t1);
		}
		return null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is Curve25519FieldElement)) {
			return false;
		}
		Curve25519FieldElement o = (Curve25519FieldElement)other;
		return Nat256.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 8);
	}
}
