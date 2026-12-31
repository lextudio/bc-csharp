namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SecP256K1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"));

	protected internal int[] x;

	public SecP256K1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SecP256K1FieldElement");
		}
		this.x = ((int[])(object)SecP256K1Field.FromBigInteger(x));
	}

	public SecP256K1FieldElement() {
		this.x = ((int[])(object)Nat256.Create());
	}

	protected internal SecP256K1FieldElement(uint[] x) {
		int[] x_ = ((int[])(object)x);
		this.x = x_;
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

	public override void EncodeTo(byte[] buf, int off) {
		for (int i = 7; i >= 0; --i) {
			Pack.IntToBigEndian(x[i], buf, off + ((7 - i) << 2));
		}
	}

	public override int EncodedLength {
		get {
			return 32;
		}
	}

	public override string FieldName {
		get {
			return "SecP256K1Field";
		}
	}

	public override int FieldSize {
		get {
			return 256;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		SecP256K1Field.Add((uint[])(object)(x), (uint[])(object)(((SecP256K1FieldElement)b).x), (uint[])(object)(z));
		return new SecP256K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat256.Create());
		SecP256K1Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SecP256K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		SecP256K1Field.Subtract((uint[])(object)(x), (uint[])(object)(((SecP256K1FieldElement)b).x), (uint[])(object)(z));
		return new SecP256K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		SecP256K1Field.Multiply((uint[])(object)(x), (uint[])(object)(((SecP256K1FieldElement)b).x), (uint[])(object)(z));
		return new SecP256K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat256.Create());
		SecP256K1Field.Inv((uint[])(object)(((SecP256K1FieldElement)b).x), (uint[])(object)(z));
		SecP256K1Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SecP256K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat256.Create());
		SecP256K1Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SecP256K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat256.Create());
		SecP256K1Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SecP256K1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SecP256K1FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat256.Create());
		SecP256K1Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SecP256K1FieldElement((uint[])(object)(z));
	}

	// D.1.4 91
	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		/*
		 * Raise this element to the exponent 2^254 - 2^30 - 2^7 - 2^6 - 2^5 - 2^4 - 2^2
		 *
		 * Breaking up the exponent's binary representation into "repunits", we get:
		 * { 223 1s } { 1 0s } { 22 1s } { 4 0s } { 2 1s } { 2 0s }
		 *
		 * Therefore we need an addition chain containing 2, 22, 223 (the lengths of the repunits)
		 * We use: 1, [2], 3, 6, 9, 11, [22], 44, 88, 176, 220, [223]
		 */
		int[] x1 = this.x;
		if (Nat256.IsZero(x1) || Nat256.IsOne((uint[])(object)(x1))) {
			return this;
		}
		int[] tt0 = ((int[])(object)Nat256.CreateExt());
		int[] x2 = ((int[])(object)Nat256.Create());
		SecP256K1Field.Square((uint[])(object)(x1), (uint[])(object)(x2), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x2), (uint[])(object)(x1), (uint[])(object)(x2), (uint[])(object)(tt0));
		int[] x3 = ((int[])(object)Nat256.Create());
		SecP256K1Field.Square((uint[])(object)(x2), (uint[])(object)(x3), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x3), (uint[])(object)(x1), (uint[])(object)(x3), (uint[])(object)(tt0));
		int[] x6 = ((int[])(object)Nat256.Create());
		SecP256K1Field.SquareN((uint[])(object)(x3), 3, (uint[])(object)(x6), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x6), (uint[])(object)(x3), (uint[])(object)(x6), (uint[])(object)(tt0));
		int[] x9 = x6;
		SecP256K1Field.SquareN((uint[])(object)(x6), 3, (uint[])(object)(x9), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x9), (uint[])(object)(x3), (uint[])(object)(x9), (uint[])(object)(tt0));
		int[] x11 = x9;
		SecP256K1Field.SquareN((uint[])(object)(x9), 2, (uint[])(object)(x11), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x11), (uint[])(object)(x2), (uint[])(object)(x11), (uint[])(object)(tt0));
		int[] x22 = ((int[])(object)Nat256.Create());
		SecP256K1Field.SquareN((uint[])(object)(x11), 11, (uint[])(object)(x22), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x22), (uint[])(object)(x11), (uint[])(object)(x22), (uint[])(object)(tt0));
		int[] x44 = x11;
		SecP256K1Field.SquareN((uint[])(object)(x22), 22, (uint[])(object)(x44), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x44), (uint[])(object)(x22), (uint[])(object)(x44), (uint[])(object)(tt0));
		int[] x88 = ((int[])(object)Nat256.Create());
		SecP256K1Field.SquareN((uint[])(object)(x44), 44, (uint[])(object)(x88), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x88), (uint[])(object)(x44), (uint[])(object)(x88), (uint[])(object)(tt0));
		int[] x176 = ((int[])(object)Nat256.Create());
		SecP256K1Field.SquareN((uint[])(object)(x88), 88, (uint[])(object)(x176), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x176), (uint[])(object)(x88), (uint[])(object)(x176), (uint[])(object)(tt0));
		int[] x220 = x88;
		SecP256K1Field.SquareN((uint[])(object)(x176), 44, (uint[])(object)(x220), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x220), (uint[])(object)(x44), (uint[])(object)(x220), (uint[])(object)(tt0));
		int[] x223 = x44;
		SecP256K1Field.SquareN((uint[])(object)(x220), 3, (uint[])(object)(x223), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(x223), (uint[])(object)(x3), (uint[])(object)(x223), (uint[])(object)(tt0));
		int[] t1 = x223;
		SecP256K1Field.SquareN((uint[])(object)(t1), 23, (uint[])(object)(t1), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x22), (uint[])(object)(t1), (uint[])(object)(tt0));
		SecP256K1Field.SquareN((uint[])(object)(t1), 6, (uint[])(object)(t1), (uint[])(object)(tt0));
		SecP256K1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x2), (uint[])(object)(t1), (uint[])(object)(tt0));
		SecP256K1Field.SquareN((uint[])(object)(t1), 2, (uint[])(object)(t1), (uint[])(object)(tt0));
		int[] t2 = x2;
		SecP256K1Field.Square((uint[])(object)(t1), (uint[])(object)(t2), (uint[])(object)(tt0));
		return Nat256.Eq((uint[])(object)(x1), (uint[])(object)(t2)) ? new SecP256K1FieldElement((uint[])(object)(t1)) : null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecP256K1FieldElement)) {
			return false;
		}
		SecP256K1FieldElement o = (SecP256K1FieldElement)other;
		return Nat256.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 8);
	}
}
