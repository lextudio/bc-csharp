namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat192 = Org.BouncyCastle.Math.Raw.Nat192;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SecP192K1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFEE37"));

	protected internal int[] x;

	public SecP192K1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SecP192K1FieldElement");
		}
		this.x = ((int[])(object)SecP192K1Field.FromBigInteger(x));
	}

	public SecP192K1FieldElement() {
		this.x = ((int[])(object)Nat192.Create());
	}

	protected internal SecP192K1FieldElement(uint[] x) {
		int[] x_ = ((int[])(object)x);
		this.x = x_;
	}

	public override bool IsZero {
		get {
			return Nat192.IsZero((uint[])(object)(x));
		}
	}

	public override bool IsOne {
		get {
			return Nat192.IsOne((uint[])(object)(x));
		}
	}

	public override bool TestBitZero() {
		return unchecked((int)(Nat192.GetBit((uint[])(object)(x), 0))) == 1;
	}

	public override BigInteger ToBigInteger() {
		return Nat192.ToBigInteger((uint[])(object)(x));
	}

	public override void EncodeTo(byte[] buf, int off) {
		for (int i = 5; i >= 0; --i) {
			Pack.IntToBigEndian(x[i], buf, off + ((5 - i) << 2));
		}
	}

	public override int EncodedLength {
		get {
			return 24;
		}
	}

	public override string FieldName {
		get {
			return "SecP192K1Field";
		}
	}

	public override int FieldSize {
		get {
			return 192;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192K1Field.Add((uint[])(object)(x), (uint[])(object)(((SecP192K1FieldElement)b).x), (uint[])(object)(z));
		return new SecP192K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192K1Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SecP192K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192K1Field.Subtract((uint[])(object)(x), (uint[])(object)(((SecP192K1FieldElement)b).x), (uint[])(object)(z));
		return new SecP192K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192K1Field.Multiply((uint[])(object)(x), (uint[])(object)(((SecP192K1FieldElement)b).x), (uint[])(object)(z));
		return new SecP192K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat192.Create());
		SecP192K1Field.Inv((uint[])(object)(((SecP192K1FieldElement)b).x), (uint[])(object)(z));
		SecP192K1Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SecP192K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192K1Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SecP192K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192K1Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SecP192K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SecP192K1FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat192.Create());
		SecP192K1Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SecP192K1FieldElement((uint[])(object)(z));
	}

	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		/*
		 * Raise this element to the exponent 2^190 - 2^30 - 2^10 - 2^6 - 2^5 - 2^4 - 2^1
		 *
		 * Breaking up the exponent's binary representation into "repunits", we get:
		 * { 159 1s } { 1 0s } { 19 1s } { 1 0s } { 3 1s } { 3 0s } { 3 1s } { 1 0s }
		 *
		 * Therefore we need an addition chain containing 3, 19, 159 (the lengths of the repunits)
		 * We use: 1, 2, [3], 6, 8, 16, [19], 35, 70, 140, [159]
		 */
		int[] x1 = this.x;
		if (Nat192.IsZero((uint[])(object)(x1)) || Nat192.IsOne((uint[])(object)(x1))) {
			return this;
		}
		int[] x2 = ((int[])(object)Nat192.Create());
		SecP192K1Field.Square((uint[])(object)(x1), (uint[])(object)(x2));
		SecP192K1Field.Multiply((uint[])(object)(x2), (uint[])(object)(x1), (uint[])(object)(x2));
		int[] x3 = ((int[])(object)Nat192.Create());
		SecP192K1Field.Square((uint[])(object)(x2), (uint[])(object)(x3));
		SecP192K1Field.Multiply((uint[])(object)(x3), (uint[])(object)(x1), (uint[])(object)(x3));
		int[] x6 = ((int[])(object)Nat192.Create());
		SecP192K1Field.SquareN((uint[])(object)(x3), 3, (uint[])(object)(x6));
		SecP192K1Field.Multiply((uint[])(object)(x6), (uint[])(object)(x3), (uint[])(object)(x6));
		int[] x8 = x6;
		SecP192K1Field.SquareN((uint[])(object)(x6), 2, (uint[])(object)(x8));
		SecP192K1Field.Multiply((uint[])(object)(x8), (uint[])(object)(x2), (uint[])(object)(x8));
		int[] x16 = x2;
		SecP192K1Field.SquareN((uint[])(object)(x8), 8, (uint[])(object)(x16));
		SecP192K1Field.Multiply((uint[])(object)(x16), (uint[])(object)(x8), (uint[])(object)(x16));
		int[] x19 = x8;
		SecP192K1Field.SquareN((uint[])(object)(x16), 3, (uint[])(object)(x19));
		SecP192K1Field.Multiply((uint[])(object)(x19), (uint[])(object)(x3), (uint[])(object)(x19));
		int[] x35 = ((int[])(object)Nat192.Create());
		SecP192K1Field.SquareN((uint[])(object)(x19), 16, (uint[])(object)(x35));
		SecP192K1Field.Multiply((uint[])(object)(x35), (uint[])(object)(x16), (uint[])(object)(x35));
		int[] x70 = x16;
		SecP192K1Field.SquareN((uint[])(object)(x35), 35, (uint[])(object)(x70));
		SecP192K1Field.Multiply((uint[])(object)(x70), (uint[])(object)(x35), (uint[])(object)(x70));
		int[] x140 = x35;
		SecP192K1Field.SquareN((uint[])(object)(x70), 70, (uint[])(object)(x140));
		SecP192K1Field.Multiply((uint[])(object)(x140), (uint[])(object)(x70), (uint[])(object)(x140));
		int[] x159 = x70;
		SecP192K1Field.SquareN((uint[])(object)(x140), 19, (uint[])(object)(x159));
		SecP192K1Field.Multiply((uint[])(object)(x159), (uint[])(object)(x19), (uint[])(object)(x159));
		int[] t1 = x159;
		SecP192K1Field.SquareN((uint[])(object)(t1), 20, (uint[])(object)(t1));
		SecP192K1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x19), (uint[])(object)(t1));
		SecP192K1Field.SquareN((uint[])(object)(t1), 4, (uint[])(object)(t1));
		SecP192K1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x3), (uint[])(object)(t1));
		SecP192K1Field.SquareN((uint[])(object)(t1), 6, (uint[])(object)(t1));
		SecP192K1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x3), (uint[])(object)(t1));
		SecP192K1Field.Square((uint[])(object)(t1), (uint[])(object)(t1));
		int[] t2 = x3;
		SecP192K1Field.Square((uint[])(object)(t1), (uint[])(object)(t2));
		return Nat192.Eq((uint[])(object)(x1), (uint[])(object)(t2)) ? new SecP192K1FieldElement((uint[])(object)(t1)) : null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecP192K1FieldElement)) {
			return false;
		}
		SecP192K1FieldElement o = (SecP192K1FieldElement)other;
		return Nat192.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 6);
	}
}
