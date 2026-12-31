namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat224 = Org.BouncyCastle.Math.Raw.Nat224;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SecP224K1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFE56D"));

	// Calculated as ECConstants.TWO.modPow(Q.shiftRight(2), Q)
	private static readonly int[] PRECOMP_POW2 = new int[] { 0x33bfd202, unchecked((int)0xdcfad133), 0x2287624a, unchecked((int)0xc3811ba8), unchecked((int)0xa85558fc), 0x1eaef5d7, unchecked((int)0x8edf154c) };

	protected internal int[] x;

	public SecP224K1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SecP224K1FieldElement");
		}
		this.x = ((int[])(object)SecP224K1Field.FromBigInteger(x));
	}

	public SecP224K1FieldElement() {
		this.x = ((int[])(object)Nat224.Create());
	}

	protected internal SecP224K1FieldElement(uint[] x) {
		int[] x_ = ((int[])(object)x);
		this.x = x_;
	}

	public override bool IsZero {
		get {
			return Nat224.IsZero((uint[])(object)(x));
		}
	}

	public override bool IsOne {
		get {
			return Nat224.IsOne((uint[])(object)(x));
		}
	}

	public override bool TestBitZero() {
		return unchecked((int)(Nat224.GetBit((uint[])(object)(x), 0))) == 1;
	}

	public override BigInteger ToBigInteger() {
		return Nat224.ToBigInteger((uint[])(object)(x));
	}

	public override void EncodeTo(byte[] buf, int off) {
		for (int i = 6; i >= 0; --i) {
			Pack.IntToBigEndian(x[i], buf, off + ((6 - i) << 2));
		}
	}

	public override int EncodedLength {
		get {
			return 28;
		}
	}

	public override string FieldName {
		get {
			return "SecP224K1Field";
		}
	}

	public override int FieldSize {
		get {
			return 224;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224K1Field.Add((uint[])(object)(x), (uint[])(object)(((SecP224K1FieldElement)b).x), (uint[])(object)(z));
		return new SecP224K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224K1Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SecP224K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224K1Field.Subtract((uint[])(object)(x), (uint[])(object)(((SecP224K1FieldElement)b).x), (uint[])(object)(z));
		return new SecP224K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224K1Field.Multiply((uint[])(object)(x), (uint[])(object)(((SecP224K1FieldElement)b).x), (uint[])(object)(z));
		return new SecP224K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat224.Create());
		SecP224K1Field.Inv((uint[])(object)(((SecP224K1FieldElement)b).x), (uint[])(object)(z));
		SecP224K1Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SecP224K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224K1Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SecP224K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224K1Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SecP224K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SecP224K1FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat224.Create());
		SecP224K1Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SecP224K1FieldElement((uint[])(object)(z));
	}

	// D.1.4 91
	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		/*
		 * Q == 8m + 5, so we use Pocklington's method for this case.
		 *
		 * First, raise this element to the exponent 2^221 - 2^29 - 2^9 - 2^8 - 2^6 - 2^4 - 2^1 (i.e. m + 1)
		 *
		 * Breaking up the exponent's binary representation into "repunits", we get:
		 * { 191 1s } { 1 0s } { 19 1s } { 2 0s } { 1 1s } { 1 0s } { 1 1s } { 1 0s } { 3 1s } { 1 0s }
		 *
		 * Therefore we need an addition chain containing 1, 3, 19, 191 (the lengths of the repunits)
		 * We use: [1], 2, [3], 4, 8, 11, [19], 23, 42, 84, 107, [191]
		 */
		int[] x1 = this.x;
		if (Nat224.IsZero((uint[])(object)(x1)) || Nat224.IsOne((uint[])(object)(x1))) {
			return this;
		}
		int[] x2 = ((int[])(object)Nat224.Create());
		SecP224K1Field.Square((uint[])(object)(x1), (uint[])(object)(x2));
		SecP224K1Field.Multiply((uint[])(object)(x2), (uint[])(object)(x1), (uint[])(object)(x2));
		int[] x3 = x2;
		SecP224K1Field.Square((uint[])(object)(x2), (uint[])(object)(x3));
		SecP224K1Field.Multiply((uint[])(object)(x3), (uint[])(object)(x1), (uint[])(object)(x3));
		int[] x4 = ((int[])(object)Nat224.Create());
		SecP224K1Field.Square((uint[])(object)(x3), (uint[])(object)(x4));
		SecP224K1Field.Multiply((uint[])(object)(x4), (uint[])(object)(x1), (uint[])(object)(x4));
		int[] x8 = ((int[])(object)Nat224.Create());
		SecP224K1Field.SquareN((uint[])(object)(x4), 4, (uint[])(object)(x8));
		SecP224K1Field.Multiply((uint[])(object)(x8), (uint[])(object)(x4), (uint[])(object)(x8));
		int[] x11 = ((int[])(object)Nat224.Create());
		SecP224K1Field.SquareN((uint[])(object)(x8), 3, (uint[])(object)(x11));
		SecP224K1Field.Multiply((uint[])(object)(x11), (uint[])(object)(x3), (uint[])(object)(x11));
		int[] x19 = x11;
		SecP224K1Field.SquareN((uint[])(object)(x11), 8, (uint[])(object)(x19));
		SecP224K1Field.Multiply((uint[])(object)(x19), (uint[])(object)(x8), (uint[])(object)(x19));
		int[] x23 = x8;
		SecP224K1Field.SquareN((uint[])(object)(x19), 4, (uint[])(object)(x23));
		SecP224K1Field.Multiply((uint[])(object)(x23), (uint[])(object)(x4), (uint[])(object)(x23));
		int[] x42 = x4;
		SecP224K1Field.SquareN((uint[])(object)(x23), 19, (uint[])(object)(x42));
		SecP224K1Field.Multiply((uint[])(object)(x42), (uint[])(object)(x19), (uint[])(object)(x42));
		int[] x84 = ((int[])(object)Nat224.Create());
		SecP224K1Field.SquareN((uint[])(object)(x42), 42, (uint[])(object)(x84));
		SecP224K1Field.Multiply((uint[])(object)(x84), (uint[])(object)(x42), (uint[])(object)(x84));
		int[] x107 = x42;
		SecP224K1Field.SquareN((uint[])(object)(x84), 23, (uint[])(object)(x107));
		SecP224K1Field.Multiply((uint[])(object)(x107), (uint[])(object)(x23), (uint[])(object)(x107));
		int[] x191 = x23;
		SecP224K1Field.SquareN((uint[])(object)(x107), 84, (uint[])(object)(x191));
		SecP224K1Field.Multiply((uint[])(object)(x191), (uint[])(object)(x84), (uint[])(object)(x191));
		int[] t1 = x191;
		SecP224K1Field.SquareN((uint[])(object)(t1), 20, (uint[])(object)(t1));
		SecP224K1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x19), (uint[])(object)(t1));
		SecP224K1Field.SquareN((uint[])(object)(t1), 3, (uint[])(object)(t1));
		SecP224K1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x1), (uint[])(object)(t1));
		SecP224K1Field.SquareN((uint[])(object)(t1), 2, (uint[])(object)(t1));
		SecP224K1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x1), (uint[])(object)(t1));
		SecP224K1Field.SquareN((uint[])(object)(t1), 4, (uint[])(object)(t1));
		SecP224K1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x3), (uint[])(object)(t1));
		SecP224K1Field.Square((uint[])(object)(t1), (uint[])(object)(t1));
		int[] t2 = x84;
		SecP224K1Field.Square((uint[])(object)(t1), (uint[])(object)(t2));
		if (Nat224.Eq((uint[])(object)(x1), (uint[])(object)(t2))) {
			return new SecP224K1FieldElement((uint[])(object)(t1));
		}
		/*
		 * If the first guess is incorrect, we multiply by a precomputed power of 2 to get the second guess,
		 * which is ((4x)^(m + 1))/2 mod Q
		 */
		SecP224K1Field.Multiply((uint[])(object)(t1), (uint[])(object)(PRECOMP_POW2), (uint[])(object)(t1));
		SecP224K1Field.Square((uint[])(object)(t1), (uint[])(object)(t2));
		if (Nat224.Eq((uint[])(object)(x1), (uint[])(object)(t2))) {
			return new SecP224K1FieldElement((uint[])(object)(t1));
		}
		return null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecP224K1FieldElement)) {
			return false;
		}
		SecP224K1FieldElement o = (SecP224K1FieldElement)other;
		return Nat224.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 7);
	}
}
