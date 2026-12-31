namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat128 = Org.BouncyCastle.Math.Raw.Nat128;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SecP128R1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("FFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFF"));

	protected internal int[] x;

	public SecP128R1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SecP128R1FieldElement");
		}
		this.x = ((int[])(object)SecP128R1Field.FromBigInteger(x));
	}

	public SecP128R1FieldElement() {
		this.x = ((int[])(object)Nat128.Create());
	}

	protected internal SecP128R1FieldElement(uint[] x) {
		int[] x_ = ((int[])(object)x);
		this.x = x_;
	}

	public override bool IsZero {
		get {
			return Nat128.IsZero((uint[])(object)(x));
		}
	}

	public override bool IsOne {
		get {
			return Nat128.IsOne((uint[])(object)(x));
		}
	}

	public override bool TestBitZero() {
		return unchecked((int)(Nat128.GetBit((uint[])(object)(x), 0))) == 1;
	}

	public override BigInteger ToBigInteger() {
		return Nat128.ToBigInteger((uint[])(object)(x));
	}

	public override void EncodeTo(byte[] buf, int off) {
		for (int i = 3; i >= 0; --i) {
			Pack.IntToBigEndian(x[i], buf, off + ((3 - i) << 2));
		}
	}

	public override int EncodedLength {
		get {
			return 16;
		}
	}

	public override string FieldName {
		get {
			return "SecP128R1Field";
		}
	}

	public override int FieldSize {
		get {
			return 128;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat128.Create());
		SecP128R1Field.Add((uint[])(object)(x), (uint[])(object)(((SecP128R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP128R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat128.Create());
		SecP128R1Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SecP128R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat128.Create());
		SecP128R1Field.Subtract((uint[])(object)(x), (uint[])(object)(((SecP128R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP128R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat128.Create());
		SecP128R1Field.Multiply((uint[])(object)(x), (uint[])(object)(((SecP128R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP128R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat128.Create());
		SecP128R1Field.Inv((uint[])(object)(((SecP128R1FieldElement)b).x), (uint[])(object)(z));
		SecP128R1Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SecP128R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat128.Create());
		SecP128R1Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SecP128R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat128.Create());
		SecP128R1Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SecP128R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SecP128R1FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat128.Create());
		SecP128R1Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SecP128R1FieldElement((uint[])(object)(z));
	}

	// D.1.4 91
	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		/*
		 * Raise this element to the exponent 2^126 - 2^95
		 *
		 * Breaking up the exponent's binary representation into "repunits", we get:
		 *     { 31 1s } { 95 0s }
		 *
		 * Therefore we need an addition chain containing 31 (the length of the repunit) We use:
		 *     1, 2, 4, 8, 10, 20, 30, [31]
		 */
		int[] x1 = this.x;
		if (Nat128.IsZero((uint[])(object)(x1)) || Nat128.IsOne((uint[])(object)(x1))) {
			return this;
		}
		int[] x2 = ((int[])(object)Nat128.Create());
		SecP128R1Field.Square((uint[])(object)(x1), (uint[])(object)(x2));
		SecP128R1Field.Multiply((uint[])(object)(x2), (uint[])(object)(x1), (uint[])(object)(x2));
		int[] x4 = ((int[])(object)Nat128.Create());
		SecP128R1Field.SquareN((uint[])(object)(x2), 2, (uint[])(object)(x4));
		SecP128R1Field.Multiply((uint[])(object)(x4), (uint[])(object)(x2), (uint[])(object)(x4));
		int[] x8 = ((int[])(object)Nat128.Create());
		SecP128R1Field.SquareN((uint[])(object)(x4), 4, (uint[])(object)(x8));
		SecP128R1Field.Multiply((uint[])(object)(x8), (uint[])(object)(x4), (uint[])(object)(x8));
		int[] x10 = x4;
		SecP128R1Field.SquareN((uint[])(object)(x8), 2, (uint[])(object)(x10));
		SecP128R1Field.Multiply((uint[])(object)(x10), (uint[])(object)(x2), (uint[])(object)(x10));
		int[] x20 = x2;
		SecP128R1Field.SquareN((uint[])(object)(x10), 10, (uint[])(object)(x20));
		SecP128R1Field.Multiply((uint[])(object)(x20), (uint[])(object)(x10), (uint[])(object)(x20));
		int[] x30 = x8;
		SecP128R1Field.SquareN((uint[])(object)(x20), 10, (uint[])(object)(x30));
		SecP128R1Field.Multiply((uint[])(object)(x30), (uint[])(object)(x10), (uint[])(object)(x30));
		int[] x31 = x10;
		SecP128R1Field.Square((uint[])(object)(x30), (uint[])(object)(x31));
		SecP128R1Field.Multiply((uint[])(object)(x31), (uint[])(object)(x1), (uint[])(object)(x31));
		int[] t1 = x31;
		SecP128R1Field.SquareN((uint[])(object)(t1), 95, (uint[])(object)(t1));
		int[] t2 = x30;
		SecP128R1Field.Square((uint[])(object)(t1), (uint[])(object)(t2));
		return Nat128.Eq((uint[])(object)(x1), (uint[])(object)(t2)) ? new SecP128R1FieldElement((uint[])(object)(t1)) : null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecP128R1FieldElement)) {
			return false;
		}
		SecP128R1FieldElement o = (SecP128R1FieldElement)other;
		return Nat128.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 4);
	}
}
