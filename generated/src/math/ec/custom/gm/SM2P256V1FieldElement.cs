namespace Org.BouncyCastle.Math.EC.Custom.GM;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;

public partial class SM2P256V1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF"));

	protected internal int[] x;

	public SM2P256V1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SM2P256V1FieldElement");
		}
		this.x = ((int[])(object)SM2P256V1Field.FromBigInteger(x));
	}

	public SM2P256V1FieldElement() {
		this.x = ((int[])(object)Nat256.Create());
	}

	protected internal SM2P256V1FieldElement(uint[] x) {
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

	public override string FieldName {
		get {
			return "SM2P256V1Field";
		}
	}

	public override int FieldSize {
		get {
			return Q.BitLength();
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		SM2P256V1Field.Add((uint[])(object)(x), (uint[])(object)(((SM2P256V1FieldElement)b).x), (uint[])(object)(z));
		return new SM2P256V1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat256.Create());
		SM2P256V1Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SM2P256V1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		SM2P256V1Field.Subtract((uint[])(object)(x), (uint[])(object)(((SM2P256V1FieldElement)b).x), (uint[])(object)(z));
		return new SM2P256V1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		SM2P256V1Field.Multiply((uint[])(object)(x), (uint[])(object)(((SM2P256V1FieldElement)b).x), (uint[])(object)(z));
		return new SM2P256V1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat256.Create());
		SM2P256V1Field.Inv((uint[])(object)(((SM2P256V1FieldElement)b).x), (uint[])(object)(z));
		SM2P256V1Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SM2P256V1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat256.Create());
		SM2P256V1Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SM2P256V1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat256.Create());
		SM2P256V1Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SM2P256V1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SM2P256V1FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat256.Create());
		SM2P256V1Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SM2P256V1FieldElement((uint[])(object)(z));
	}

	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		/*
		 * Raise this element to the exponent 2^254 - 2^222 - 2^94 + 2^62
		 *
		 * Breaking up the exponent's binary representation into "repunits", we get:
		 * { 31 1s } { 1 0s } { 128 1s } { 31 0s } { 1 1s } { 62 0s }
		 *
		 * We use an addition chain for the beginning: [1], 2, 3, 6, 12, [24], 30, [31]
		 */
		int[] x1 = this.x;
		if (Nat256.IsZero(x1) || Nat256.IsOne((uint[])(object)(x1))) {
			return this;
		}
		int[] x2 = ((int[])(object)Nat256.Create());
		SM2P256V1Field.Square((uint[])(object)(x1), (uint[])(object)(x2));
		SM2P256V1Field.Multiply((uint[])(object)(x2), (uint[])(object)(x1), (uint[])(object)(x2));
		int[] x4 = ((int[])(object)Nat256.Create());
		SM2P256V1Field.SquareN((uint[])(object)(x2), 2, (uint[])(object)(x4));
		SM2P256V1Field.Multiply((uint[])(object)(x4), (uint[])(object)(x2), (uint[])(object)(x4));
		int[] x6 = ((int[])(object)Nat256.Create());
		SM2P256V1Field.SquareN((uint[])(object)(x4), 2, (uint[])(object)(x6));
		SM2P256V1Field.Multiply((uint[])(object)(x6), (uint[])(object)(x2), (uint[])(object)(x6));
		int[] x12 = x2;
		SM2P256V1Field.SquareN((uint[])(object)(x6), 6, (uint[])(object)(x12));
		SM2P256V1Field.Multiply((uint[])(object)(x12), (uint[])(object)(x6), (uint[])(object)(x12));
		int[] x24 = ((int[])(object)Nat256.Create());
		SM2P256V1Field.SquareN((uint[])(object)(x12), 12, (uint[])(object)(x24));
		SM2P256V1Field.Multiply((uint[])(object)(x24), (uint[])(object)(x12), (uint[])(object)(x24));
		int[] x30 = x12;
		SM2P256V1Field.SquareN((uint[])(object)(x24), 6, (uint[])(object)(x30));
		SM2P256V1Field.Multiply((uint[])(object)(x30), (uint[])(object)(x6), (uint[])(object)(x30));
		int[] x31 = x6;
		SM2P256V1Field.Square((uint[])(object)(x30), (uint[])(object)(x31));
		SM2P256V1Field.Multiply((uint[])(object)(x31), (uint[])(object)(x1), (uint[])(object)(x31));
		int[] t1 = x24;
		SM2P256V1Field.SquareN((uint[])(object)(x31), 31, (uint[])(object)(t1));
		int[] x62 = x30;
		SM2P256V1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x31), (uint[])(object)(x62));
		SM2P256V1Field.SquareN((uint[])(object)(t1), 32, (uint[])(object)(t1));
		SM2P256V1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x62), (uint[])(object)(t1));
		SM2P256V1Field.SquareN((uint[])(object)(t1), 62, (uint[])(object)(t1));
		SM2P256V1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x62), (uint[])(object)(t1));
		SM2P256V1Field.SquareN((uint[])(object)(t1), 4, (uint[])(object)(t1));
		SM2P256V1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x4), (uint[])(object)(t1));
		SM2P256V1Field.SquareN((uint[])(object)(t1), 32, (uint[])(object)(t1));
		SM2P256V1Field.Multiply((uint[])(object)(t1), (uint[])(object)(x1), (uint[])(object)(t1));
		SM2P256V1Field.SquareN((uint[])(object)(t1), 62, (uint[])(object)(t1));
		int[] t2 = x4;
		SM2P256V1Field.Square((uint[])(object)(t1), (uint[])(object)(t2));
		return Nat256.Eq((uint[])(object)(x1), (uint[])(object)(t2)) ? new SM2P256V1FieldElement((uint[])(object)(t1)) : null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SM2P256V1FieldElement)) {
			return false;
		}
		SM2P256V1FieldElement o = (SM2P256V1FieldElement)other;
		return Nat256.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 8);
	}
}
