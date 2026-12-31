namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat160 = Org.BouncyCastle.Math.Raw.Nat160;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SecP160R2FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFAC73"));

	protected internal int[] x;

	public SecP160R2FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SecP160R2FieldElement");
		}
		this.x = ((int[])(object)SecP160R2Field.FromBigInteger(x));
	}

	public SecP160R2FieldElement() {
		this.x = ((int[])(object)Nat160.Create());
	}

	protected internal SecP160R2FieldElement(uint[] x) {
		int[] x_ = ((int[])(object)x);
		this.x = x_;
	}

	public override bool IsZero {
		get {
			return Nat160.IsZero((uint[])(object)(x));
		}
	}

	public override bool IsOne {
		get {
			return Nat160.IsOne((uint[])(object)(x));
		}
	}

	public override bool TestBitZero() {
		return unchecked((int)(Nat160.GetBit((uint[])(object)(x), 0))) == 1;
	}

	public override BigInteger ToBigInteger() {
		return Nat160.ToBigInteger((uint[])(object)(x));
	}

	public override void EncodeTo(byte[] buf, int off) {
		for (int i = 4; i >= 0; --i) {
			Pack.IntToBigEndian(x[i], buf, off + ((4 - i) << 2));
		}
	}

	public override int EncodedLength {
		get {
			return 20;
		}
	}

	public override string FieldName {
		get {
			return "SecP160R2Field";
		}
	}

	public override int FieldSize {
		get {
			return 160;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R2Field.Add((uint[])(object)(x), (uint[])(object)(((SecP160R2FieldElement)b).x), (uint[])(object)(z));
		return new SecP160R2FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R2Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SecP160R2FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R2Field.Subtract((uint[])(object)(x), (uint[])(object)(((SecP160R2FieldElement)b).x), (uint[])(object)(z));
		return new SecP160R2FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R2Field.Multiply((uint[])(object)(x), (uint[])(object)(((SecP160R2FieldElement)b).x), (uint[])(object)(z));
		return new SecP160R2FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R2Field.Inv((uint[])(object)(((SecP160R2FieldElement)b).x), (uint[])(object)(z));
		SecP160R2Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SecP160R2FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R2Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SecP160R2FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R2Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SecP160R2FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SecP160R2FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R2Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SecP160R2FieldElement((uint[])(object)(z));
	}

	// D.1.4 91
	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		/*
		 * Raise this element to the exponent 2^158 - 2^30 - 2^12 - 2^10 - 2^7 - 2^6 - 2^5 - 2^1 - 2^0
		 *
		 * Breaking up the exponent's binary representation into "repunits", we get: { 127 1s } { 1
		 * 0s } { 17 1s } { 1 0s } { 1 1s } { 1 0s } { 2 1s } { 3 0s } { 3 1s } { 1 0s } { 1 1s }
		 *
		 * Therefore we need an addition chain containing 1, 2, 3, 17, 127 (the lengths of the repunits)
		 * We use: [1], [2], [3], 4, 7, 14, [17], 31, 62, 124, [127]
		 */
		int[] x1 = this.x;
		if (Nat160.IsZero((uint[])(object)(x1)) || Nat160.IsOne((uint[])(object)(x1))) {
			return this;
		}
		int[] x2 = ((int[])(object)Nat160.Create());
		SecP160R2Field.Square((uint[])(object)(x1), (uint[])(object)(x2));
		SecP160R2Field.Multiply((uint[])(object)(x2), (uint[])(object)(x1), (uint[])(object)(x2));
		int[] x3 = ((int[])(object)Nat160.Create());
		SecP160R2Field.Square((uint[])(object)(x2), (uint[])(object)(x3));
		SecP160R2Field.Multiply((uint[])(object)(x3), (uint[])(object)(x1), (uint[])(object)(x3));
		int[] x4 = ((int[])(object)Nat160.Create());
		SecP160R2Field.Square((uint[])(object)(x3), (uint[])(object)(x4));
		SecP160R2Field.Multiply((uint[])(object)(x4), (uint[])(object)(x1), (uint[])(object)(x4));
		int[] x7 = ((int[])(object)Nat160.Create());
		SecP160R2Field.SquareN((uint[])(object)(x4), 3, (uint[])(object)(x7));
		SecP160R2Field.Multiply((uint[])(object)(x7), (uint[])(object)(x3), (uint[])(object)(x7));
		int[] x14 = x4;
		SecP160R2Field.SquareN((uint[])(object)(x7), 7, (uint[])(object)(x14));
		SecP160R2Field.Multiply((uint[])(object)(x14), (uint[])(object)(x7), (uint[])(object)(x14));
		int[] x17 = x7;
		SecP160R2Field.SquareN((uint[])(object)(x14), 3, (uint[])(object)(x17));
		SecP160R2Field.Multiply((uint[])(object)(x17), (uint[])(object)(x3), (uint[])(object)(x17));
		int[] x31 = ((int[])(object)Nat160.Create());
		SecP160R2Field.SquareN((uint[])(object)(x17), 14, (uint[])(object)(x31));
		SecP160R2Field.Multiply((uint[])(object)(x31), (uint[])(object)(x14), (uint[])(object)(x31));
		int[] x62 = x14;
		SecP160R2Field.SquareN((uint[])(object)(x31), 31, (uint[])(object)(x62));
		SecP160R2Field.Multiply((uint[])(object)(x62), (uint[])(object)(x31), (uint[])(object)(x62));
		int[] x124 = x31;
		SecP160R2Field.SquareN((uint[])(object)(x62), 62, (uint[])(object)(x124));
		SecP160R2Field.Multiply((uint[])(object)(x124), (uint[])(object)(x62), (uint[])(object)(x124));
		int[] x127 = x62;
		SecP160R2Field.SquareN((uint[])(object)(x124), 3, (uint[])(object)(x127));
		SecP160R2Field.Multiply((uint[])(object)(x127), (uint[])(object)(x3), (uint[])(object)(x127));
		int[] t1 = x127;
		SecP160R2Field.SquareN((uint[])(object)(t1), 18, (uint[])(object)(t1));
		SecP160R2Field.Multiply((uint[])(object)(t1), (uint[])(object)(x17), (uint[])(object)(t1));
		SecP160R2Field.SquareN((uint[])(object)(t1), 2, (uint[])(object)(t1));
		SecP160R2Field.Multiply((uint[])(object)(t1), (uint[])(object)(x1), (uint[])(object)(t1));
		SecP160R2Field.SquareN((uint[])(object)(t1), 3, (uint[])(object)(t1));
		SecP160R2Field.Multiply((uint[])(object)(t1), (uint[])(object)(x2), (uint[])(object)(t1));
		SecP160R2Field.SquareN((uint[])(object)(t1), 6, (uint[])(object)(t1));
		SecP160R2Field.Multiply((uint[])(object)(t1), (uint[])(object)(x3), (uint[])(object)(t1));
		SecP160R2Field.SquareN((uint[])(object)(t1), 2, (uint[])(object)(t1));
		SecP160R2Field.Multiply((uint[])(object)(t1), (uint[])(object)(x1), (uint[])(object)(t1));
		int[] t2 = x2;
		SecP160R2Field.Square((uint[])(object)(t1), (uint[])(object)(t2));
		return Nat160.Eq((uint[])(object)(x1), (uint[])(object)(t2)) ? new SecP160R2FieldElement((uint[])(object)(t1)) : null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecP160R2FieldElement)) {
			return false;
		}
		SecP160R2FieldElement o = (SecP160R2FieldElement)other;
		return Nat160.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 5);
	}
}
