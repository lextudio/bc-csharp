namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SecP521R1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));

	protected internal int[] x;

	public SecP521R1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SecP521R1FieldElement");
		}
		this.x = ((int[])(object)SecP521R1Field.FromBigInteger(x));
	}

	public SecP521R1FieldElement() {
		this.x = ((int[])(object)Nat.Create(17));
	}

	protected internal SecP521R1FieldElement(uint[] x) {
		int[] x_ = ((int[])(object)x);
		this.x = x_;
	}

	public override bool IsZero {
		get {
			return Nat.IsZero(17, (uint[])(object)(x));
		}
	}

	public override bool IsOne {
		get {
			return Nat.IsOne(17, (uint[])(object)(x));
		}
	}

	public override bool TestBitZero() {
		return unchecked((int)(Nat.GetBit((uint[])(object)(x), 0))) == 1;
	}

	public override BigInteger ToBigInteger() {
		return Nat.ToBigInteger(17, (uint[])(object)(x));
	}

	public override void EncodeTo(byte[] buf, int off) {
		Pack.IntToBigEndian_Low(x[16], buf, off, 2);
		off += 2;
		for (int i = 15; i >= 0; --i) {
			Pack.IntToBigEndian(x[i], buf, off + ((15 - i) << 2));
		}
	}

	public override int EncodedLength {
		get {
			return 66;
		}
	}

	public override string FieldName {
		get {
			return "SecP521R1Field";
		}
	}

	public override int FieldSize {
		get {
			return 521;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Add((uint[])(object)(x), (uint[])(object)(((SecP521R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP521R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat.Create(17));
		SecP521R1Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SecP521R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Subtract((uint[])(object)(x), (uint[])(object)(((SecP521R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP521R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Multiply((uint[])(object)(x), (uint[])(object)(((SecP521R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP521R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Inv((uint[])(object)(((SecP521R1FieldElement)b).x), (uint[])(object)(z));
		SecP521R1Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SecP521R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SecP521R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SecP521R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SecP521R1FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SecP521R1FieldElement((uint[])(object)(z));
	}

	// D.1.4 91
	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		// Raise this element to the exponent 2^519
		int[] x1 = this.x;
		if (Nat.IsZero(17, (uint[])(object)(x1)) || Nat.IsOne(17, (uint[])(object)(x1))) {
			return this;
		}
		int[] tt0 = ((int[])(object)Nat.Create(33));
		int[] t1 = ((int[])(object)Nat.Create(17));
		int[] t2 = ((int[])(object)Nat.Create(17));
		SecP521R1Field.SquareN((uint[])(object)(x1), 519, (uint[])(object)(t1), (uint[])(object)(tt0));
		SecP521R1Field.Square((uint[])(object)(t1), (uint[])(object)(t2), (uint[])(object)(tt0));
		return Nat.Eq(17, (uint[])(object)(x1), (uint[])(object)(t2)) ? new SecP521R1FieldElement((uint[])(object)(t1)) : null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecP521R1FieldElement)) {
			return false;
		}
		SecP521R1FieldElement o = (SecP521R1FieldElement)other;
		return Nat.Eq(17, (uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 17);
	}
}
