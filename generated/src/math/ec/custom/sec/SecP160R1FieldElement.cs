namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat160 = Org.BouncyCastle.Math.Raw.Nat160;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SecP160R1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFF"));

	protected internal int[] x;

	public SecP160R1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SecP160R1FieldElement");
		}
		this.x = ((int[])(object)SecP160R1Field.FromBigInteger(x));
	}

	public SecP160R1FieldElement() {
		this.x = ((int[])(object)Nat160.Create());
	}

	protected internal SecP160R1FieldElement(uint[] x) {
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
			return "SecP160R1Field";
		}
	}

	public override int FieldSize {
		get {
			return 160;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R1Field.Add((uint[])(object)(x), (uint[])(object)(((SecP160R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP160R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R1Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SecP160R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R1Field.Subtract((uint[])(object)(x), (uint[])(object)(((SecP160R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP160R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R1Field.Multiply((uint[])(object)(x), (uint[])(object)(((SecP160R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP160R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R1Field.Inv((uint[])(object)(((SecP160R1FieldElement)b).x), (uint[])(object)(z));
		SecP160R1Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SecP160R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R1Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SecP160R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R1Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SecP160R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SecP160R1FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat160.Create());
		SecP160R1Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SecP160R1FieldElement((uint[])(object)(z));
	}

	// D.1.4 91
	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		/*
		 * Raise this element to the exponent 2^158 - 2^29
		 *
		 * Breaking up the exponent's binary representation into "repunits", we get:
		 *     { 129 1s } { 29 0s }
		 *
		 * Therefore we need an addition chain containing 129 (the length of the repunit) We use:
		 *     1, 2, 4, 8, 16, 32, 64, 128, [129]
		 */
		int[] x1 = this.x;
		if (Nat160.IsZero((uint[])(object)(x1)) || Nat160.IsOne((uint[])(object)(x1))) {
			return this;
		}
		int[] x2 = ((int[])(object)Nat160.Create());
		SecP160R1Field.Square((uint[])(object)(x1), (uint[])(object)(x2));
		SecP160R1Field.Multiply((uint[])(object)(x2), (uint[])(object)(x1), (uint[])(object)(x2));
		int[] x4 = ((int[])(object)Nat160.Create());
		SecP160R1Field.SquareN((uint[])(object)(x2), 2, (uint[])(object)(x4));
		SecP160R1Field.Multiply((uint[])(object)(x4), (uint[])(object)(x2), (uint[])(object)(x4));
		int[] x8 = x2;
		SecP160R1Field.SquareN((uint[])(object)(x4), 4, (uint[])(object)(x8));
		SecP160R1Field.Multiply((uint[])(object)(x8), (uint[])(object)(x4), (uint[])(object)(x8));
		int[] x16 = x4;
		SecP160R1Field.SquareN((uint[])(object)(x8), 8, (uint[])(object)(x16));
		SecP160R1Field.Multiply((uint[])(object)(x16), (uint[])(object)(x8), (uint[])(object)(x16));
		int[] x32 = x8;
		SecP160R1Field.SquareN((uint[])(object)(x16), 16, (uint[])(object)(x32));
		SecP160R1Field.Multiply((uint[])(object)(x32), (uint[])(object)(x16), (uint[])(object)(x32));
		int[] x64 = x16;
		SecP160R1Field.SquareN((uint[])(object)(x32), 32, (uint[])(object)(x64));
		SecP160R1Field.Multiply((uint[])(object)(x64), (uint[])(object)(x32), (uint[])(object)(x64));
		int[] x128 = x32;
		SecP160R1Field.SquareN((uint[])(object)(x64), 64, (uint[])(object)(x128));
		SecP160R1Field.Multiply((uint[])(object)(x128), (uint[])(object)(x64), (uint[])(object)(x128));
		int[] x129 = x64;
		SecP160R1Field.Square((uint[])(object)(x128), (uint[])(object)(x129));
		SecP160R1Field.Multiply((uint[])(object)(x129), (uint[])(object)(x1), (uint[])(object)(x129));
		int[] t1 = x129;
		SecP160R1Field.SquareN((uint[])(object)(t1), 29, (uint[])(object)(t1));
		int[] t2 = x128;
		SecP160R1Field.Square((uint[])(object)(t1), (uint[])(object)(t2));
		return Nat160.Eq((uint[])(object)(x1), (uint[])(object)(t2)) ? new SecP160R1FieldElement((uint[])(object)(t1)) : null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecP160R1FieldElement)) {
			return false;
		}
		SecP160R1FieldElement o = (SecP160R1FieldElement)other;
		return Nat160.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 5);
	}
}
