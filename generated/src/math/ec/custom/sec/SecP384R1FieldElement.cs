namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SecP384R1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"));

	protected internal int[] x;

	public SecP384R1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SecP384R1FieldElement");
		}
		this.x = ((int[])(object)SecP384R1Field.FromBigInteger(x));
	}

	public SecP384R1FieldElement() {
		this.x = ((int[])(object)Nat.Create(12));
	}

	protected internal SecP384R1FieldElement(uint[] x) {
		int[] x_ = ((int[])(object)x);
		this.x = x_;
	}

	public override bool IsZero {
		get {
			return Nat.IsZero(12, (uint[])(object)(x));
		}
	}

	public override bool IsOne {
		get {
			return Nat.IsOne(12, (uint[])(object)(x));
		}
	}

	public override bool TestBitZero() {
		return unchecked((int)(Nat.GetBit((uint[])(object)(x), 0))) == 1;
	}

	public override BigInteger ToBigInteger() {
		return Nat.ToBigInteger(12, (uint[])(object)(x));
	}

	public override void EncodeTo(byte[] buf, int off) {
		for (int i = 11; i >= 0; --i) {
			Pack.IntToBigEndian(x[i], buf, off + ((11 - i) << 2));
		}
	}

	public override int EncodedLength {
		get {
			return 48;
		}
	}

	public override string FieldName {
		get {
			return "SecP384R1Field";
		}
	}

	public override int FieldSize {
		get {
			return 384;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat.Create(12));
		SecP384R1Field.Add((uint[])(object)(x), (uint[])(object)(((SecP384R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP384R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat.Create(12));
		SecP384R1Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SecP384R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat.Create(12));
		SecP384R1Field.Subtract((uint[])(object)(x), (uint[])(object)(((SecP384R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP384R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat.Create(12));
		SecP384R1Field.Multiply((uint[])(object)(x), (uint[])(object)(((SecP384R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP384R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat.Create(12));
		SecP384R1Field.Inv((uint[])(object)(((SecP384R1FieldElement)b).x), (uint[])(object)(z));
		SecP384R1Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SecP384R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat.Create(12));
		SecP384R1Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SecP384R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat.Create(12));
		SecP384R1Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SecP384R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SecP384R1FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat.Create(12));
		SecP384R1Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SecP384R1FieldElement((uint[])(object)(z));
	}

	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		// Raise this element to the exponent 2^382 - 2^126 - 2^94 + 2^30
		int[] x1 = this.x;
		if (Nat.IsZero(12, (uint[])(object)(x1)) || Nat.IsOne(12, (uint[])(object)(x1))) {
			return this;
		}
		int[] tt0 = ((int[])(object)Nat.Create(24));
		int[] t1 = ((int[])(object)Nat.Create(12));
		int[] t2 = ((int[])(object)Nat.Create(12));
		int[] t3 = ((int[])(object)Nat.Create(12));
		int[] t4 = ((int[])(object)Nat.Create(12));
		SecP384R1Field.Square((uint[])(object)(x1), (uint[])(object)(t1), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x1), (uint[])(object)(t1), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(t1), 2, (uint[])(object)(t2), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(t2), (uint[])(object)(t1), (uint[])(object)(t2), (uint[])(object)(tt0));
		SecP384R1Field.Square((uint[])(object)(t2), (uint[])(object)(t2), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(t2), (uint[])(object)(x1), (uint[])(object)(t2), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(t2), 5, (uint[])(object)(t3), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(t3), (uint[])(object)(t2), (uint[])(object)(t3), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(t3), 5, (uint[])(object)(t4), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(t4), (uint[])(object)(t2), (uint[])(object)(t4), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(t4), 15, (uint[])(object)(t2), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(t2), (uint[])(object)(t4), (uint[])(object)(t2), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(t2), 2, (uint[])(object)(t3), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(t1), (uint[])(object)(t3), (uint[])(object)(t1), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(t3), 28, (uint[])(object)(t3), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(t2), (uint[])(object)(t3), (uint[])(object)(t2), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(t2), 60, (uint[])(object)(t3), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(t3), (uint[])(object)(t2), (uint[])(object)(t3), (uint[])(object)(tt0));
		int[] r = t2;
		SecP384R1Field.SquareN((uint[])(object)(t3), 120, (uint[])(object)(r), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(r), (uint[])(object)(t3), (uint[])(object)(r), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(r), 15, (uint[])(object)(r), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(r), (uint[])(object)(t4), (uint[])(object)(r), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(r), 33, (uint[])(object)(r), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(r), (uint[])(object)(t1), (uint[])(object)(r), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(r), 64, (uint[])(object)(r), (uint[])(object)(tt0));
		SecP384R1Field.Multiply((uint[])(object)(r), (uint[])(object)(x1), (uint[])(object)(r), (uint[])(object)(tt0));
		SecP384R1Field.SquareN((uint[])(object)(r), 30, (uint[])(object)(t1), (uint[])(object)(tt0));
		SecP384R1Field.Square((uint[])(object)(t1), (uint[])(object)(t2), (uint[])(object)(tt0));
		return Nat.Eq(12, (uint[])(object)(x1), (uint[])(object)(t2)) ? new SecP384R1FieldElement((uint[])(object)(t1)) : null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecP384R1FieldElement)) {
			return false;
		}
		SecP384R1FieldElement o = (SecP384R1FieldElement)other;
		return Nat.Eq(12, (uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 12);
	}
}
