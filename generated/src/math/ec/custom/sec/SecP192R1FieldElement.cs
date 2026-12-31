namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat192 = Org.BouncyCastle.Math.Raw.Nat192;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SecP192R1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF"));

	protected internal int[] x;

	public SecP192R1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SecP192R1FieldElement");
		}
		this.x = ((int[])(object)SecP192R1Field.FromBigInteger(x));
	}

	public SecP192R1FieldElement() {
		this.x = ((int[])(object)Nat192.Create());
	}

	protected internal SecP192R1FieldElement(uint[] x) {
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
			return "SecP192R1Field";
		}
	}

	public override int FieldSize {
		get {
			return 192;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192R1Field.Add((uint[])(object)(x), (uint[])(object)(((SecP192R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP192R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192R1Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SecP192R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192R1Field.Subtract((uint[])(object)(x), (uint[])(object)(((SecP192R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP192R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192R1Field.Multiply((uint[])(object)(x), (uint[])(object)(((SecP192R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP192R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat192.Create());
		SecP192R1Field.Inv((uint[])(object)(((SecP192R1FieldElement)b).x), (uint[])(object)(z));
		SecP192R1Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SecP192R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192R1Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SecP192R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat192.Create());
		SecP192R1Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SecP192R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SecP192R1FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat192.Create());
		SecP192R1Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SecP192R1FieldElement((uint[])(object)(z));
	}

	// D.1.4 91
	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		// Raise this element to the exponent 2^190 - 2^62
		int[] x1 = this.x;
		if (Nat192.IsZero((uint[])(object)(x1)) || Nat192.IsOne((uint[])(object)(x1))) {
			return this;
		}
		int[] t1 = ((int[])(object)Nat192.Create());
		int[] t2 = ((int[])(object)Nat192.Create());
		SecP192R1Field.Square((uint[])(object)(x1), (uint[])(object)(t1));
		SecP192R1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x1), (uint[])(object)(t1));
		SecP192R1Field.SquareN((uint[])(object)(t1), 2, (uint[])(object)(t2));
		SecP192R1Field.Multiply((uint[])(object)(t2), (uint[])(object)(t1), (uint[])(object)(t2));
		SecP192R1Field.SquareN((uint[])(object)(t2), 4, (uint[])(object)(t1));
		SecP192R1Field.Multiply((uint[])(object)(t1), (uint[])(object)(t2), (uint[])(object)(t1));
		SecP192R1Field.SquareN((uint[])(object)(t1), 8, (uint[])(object)(t2));
		SecP192R1Field.Multiply((uint[])(object)(t2), (uint[])(object)(t1), (uint[])(object)(t2));
		SecP192R1Field.SquareN((uint[])(object)(t2), 16, (uint[])(object)(t1));
		SecP192R1Field.Multiply((uint[])(object)(t1), (uint[])(object)(t2), (uint[])(object)(t1));
		SecP192R1Field.SquareN((uint[])(object)(t1), 32, (uint[])(object)(t2));
		SecP192R1Field.Multiply((uint[])(object)(t2), (uint[])(object)(t1), (uint[])(object)(t2));
		SecP192R1Field.SquareN((uint[])(object)(t2), 64, (uint[])(object)(t1));
		SecP192R1Field.Multiply((uint[])(object)(t1), (uint[])(object)(t2), (uint[])(object)(t1));
		SecP192R1Field.SquareN((uint[])(object)(t1), 62, (uint[])(object)(t1));
		SecP192R1Field.Square((uint[])(object)(t1), (uint[])(object)(t2));
		return Nat192.Eq((uint[])(object)(x1), (uint[])(object)(t2)) ? new SecP192R1FieldElement((uint[])(object)(t1)) : null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecP192R1FieldElement)) {
			return false;
		}
		SecP192R1FieldElement o = (SecP192R1FieldElement)other;
		return Nat192.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 6);
	}
}
