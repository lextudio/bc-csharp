namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat224 = Org.BouncyCastle.Math.Raw.Nat224;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SecP224R1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001"));

	protected internal int[] x;

	public SecP224R1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SecP224R1FieldElement");
		}
		this.x = ((int[])(object)SecP224R1Field.FromBigInteger(x));
	}

	public SecP224R1FieldElement() {
		this.x = ((int[])(object)Nat224.Create());
	}

	protected internal SecP224R1FieldElement(uint[] x) {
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
			return "SecP224R1Field";
		}
	}

	public override int FieldSize {
		get {
			return 224;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224R1Field.Add((uint[])(object)(x), (uint[])(object)(((SecP224R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP224R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224R1Field.AddOne((uint[])(object)(x), (uint[])(object)(z));
		return new SecP224R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224R1Field.Subtract((uint[])(object)(x), (uint[])(object)(((SecP224R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP224R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224R1Field.Multiply((uint[])(object)(x), (uint[])(object)(((SecP224R1FieldElement)b).x), (uint[])(object)(z));
		return new SecP224R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		//        return multiply(b.invert());
		int[] z = ((int[])(object)Nat224.Create());
		SecP224R1Field.Inv((uint[])(object)(((SecP224R1FieldElement)b).x), (uint[])(object)(z));
		SecP224R1Field.Multiply((uint[])(object)(z), (uint[])(object)(x), (uint[])(object)(z));
		return new SecP224R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224R1Field.Negate((uint[])(object)(x), (uint[])(object)(z));
		return new SecP224R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat224.Create());
		SecP224R1Field.Square((uint[])(object)(x), (uint[])(object)(z));
		return new SecP224R1FieldElement((uint[])(object)(z));
	}

	public override ECFieldElement Invert() {
		//        return new SecP224R1FieldElement(toBigInteger().modInverse(Q));
		int[] z = ((int[])(object)Nat224.Create());
		SecP224R1Field.Inv((uint[])(object)(x), (uint[])(object)(z));
		return new SecP224R1FieldElement((uint[])(object)(z));
	}

	/// <summary>
	/// return a sqrt root - the routine verifies that the calculation returns the right value - if
	/// none exists it returns null.
	/// </summary>
	public override ECFieldElement Sqrt() {
		int[] c = this.x;
		if (Nat224.IsZero((uint[])(object)(c)) || Nat224.IsOne((uint[])(object)(c))) {
			return this;
		}
		int[] nc = ((int[])(object)Nat224.Create());
		SecP224R1Field.Negate((uint[])(object)(c), (uint[])(object)(nc));
		int[] r = Mod.Random(SecP224R1Field.P);
		int[] t = ((int[])(object)Nat224.Create());
		if (!IsSquare((uint[])(object)(c))) {
			return null;
		}
		while (!TrySqrt((uint[])(object)(nc), (uint[])(object)(r), (uint[])(object)(t))) {
			SecP224R1Field.AddOne((uint[])(object)(r), (uint[])(object)(r));
		}
		SecP224R1Field.Square((uint[])(object)(t), (uint[])(object)(r));
		return Nat224.Eq((uint[])(object)(c), (uint[])(object)(r)) ? new SecP224R1FieldElement((uint[])(object)(t)) : null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecP224R1FieldElement)) {
			return false;
		}
		SecP224R1FieldElement o = (SecP224R1FieldElement)other;
		return Nat224.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 7);
	}

	private static bool IsSquare(uint[] x) {
		int[] x_ = ((int[])(object)x);
		int[] t1 = ((int[])(object)Nat224.Create());
		int[] t2 = ((int[])(object)Nat224.Create());
		Nat224.Copy((uint[])(object)(x_), (uint[])(object)(t1));
		for (int i = 0; i < 7; ++i) {
			Nat224.Copy((uint[])(object)(t1), (uint[])(object)(t2));
			SecP224R1Field.SquareN((uint[])(object)(t1), 1 << i, (uint[])(object)(t1));
			SecP224R1Field.Multiply((uint[])(object)(t1), (uint[])(object)(t2), (uint[])(object)(t1));
		}
		SecP224R1Field.SquareN((uint[])(object)(t1), 95, (uint[])(object)(t1));
		return Nat224.IsOne((uint[])(object)(t1));
	}

	private static void RM(uint[] nc, uint[] d0, uint[] e0, uint[] d1, uint[] e1, uint[] f1, uint[] t) {
		int[] nc_ = ((int[])(object)nc);
		int[] d0_ = ((int[])(object)d0);
		int[] e0_ = ((int[])(object)e0);
		int[] d1_ = ((int[])(object)d1);
		int[] e1_ = ((int[])(object)e1);
		int[] f1_ = ((int[])(object)f1);
		int[] t_ = ((int[])(object)t);
		SecP224R1Field.Multiply((uint[])(object)(e1_), (uint[])(object)(e0_), (uint[])(object)(t_));
		SecP224R1Field.Multiply((uint[])(object)(t_), (uint[])(object)(nc_), (uint[])(object)(t_));
		SecP224R1Field.Multiply((uint[])(object)(d1_), (uint[])(object)(d0_), (uint[])(object)(f1_));
		SecP224R1Field.Add((uint[])(object)(f1_), (uint[])(object)(t_), (uint[])(object)(f1_));
		SecP224R1Field.Multiply((uint[])(object)(d1_), (uint[])(object)(e0_), (uint[])(object)(t_));
		Nat224.Copy((uint[])(object)(f1_), (uint[])(object)(d1_));
		SecP224R1Field.Multiply((uint[])(object)(e1_), (uint[])(object)(d0_), (uint[])(object)(e1_));
		SecP224R1Field.Add((uint[])(object)(e1_), (uint[])(object)(t_), (uint[])(object)(e1_));
		SecP224R1Field.Square((uint[])(object)(e1_), (uint[])(object)(f1_));
		SecP224R1Field.Multiply((uint[])(object)(f1_), (uint[])(object)(nc_), (uint[])(object)(f1_));
	}

	private static void RP(uint[] nc, uint[] d1, uint[] e1, uint[] f1, uint[] t) {
		int[] nc_ = ((int[])(object)nc);
		int[] d1_ = ((int[])(object)d1);
		int[] e1_ = ((int[])(object)e1);
		int[] f1_ = ((int[])(object)f1);
		int[] t_ = ((int[])(object)t);
		Nat224.Copy((uint[])(object)(nc_), (uint[])(object)(f1_));
		int[] d0 = ((int[])(object)Nat224.Create());
		int[] e0 = ((int[])(object)Nat224.Create());
		for (int i = 0; i < 7; ++i) {
			Nat224.Copy((uint[])(object)(d1_), (uint[])(object)(d0));
			Nat224.Copy((uint[])(object)(e1_), (uint[])(object)(e0));
			int j = 1 << i;
			while (--j >= 0) {
				RS((uint[])(object)(d1_), (uint[])(object)(e1_), (uint[])(object)(f1_), (uint[])(object)(t_));
			}
			RM((uint[])(object)(nc_), (uint[])(object)(d0), (uint[])(object)(e0), (uint[])(object)(d1_), (uint[])(object)(e1_), (uint[])(object)(f1_), (uint[])(object)(t_));
		}
	}

	private static void RS(uint[] d, uint[] e, uint[] f, uint[] t) {
		int[] d_ = ((int[])(object)d);
		int[] e_ = ((int[])(object)e);
		int[] f_ = ((int[])(object)f);
		int[] t_ = ((int[])(object)t);
		SecP224R1Field.Multiply((uint[])(object)(e_), (uint[])(object)(d_), (uint[])(object)(e_));
		SecP224R1Field.Twice((uint[])(object)(e_), (uint[])(object)(e_));
		SecP224R1Field.Square((uint[])(object)(d_), (uint[])(object)(t_));
		SecP224R1Field.Add((uint[])(object)(f_), (uint[])(object)(t_), (uint[])(object)(d_));
		SecP224R1Field.Multiply((uint[])(object)(f_), (uint[])(object)(t_), (uint[])(object)(f_));
		int c = unchecked((int)(Nat.ShiftUpBits(7, (uint[])(object)(f_), 2, unchecked((uint)(0)))));
		SecP224R1Field.Reduce32(unchecked((uint)(c)), (uint[])(object)(f_));
	}

	private static bool TrySqrt(uint[] nc, uint[] r, uint[] t) {
		int[] nc_ = ((int[])(object)nc);
		int[] r_ = ((int[])(object)r);
		int[] t_ = ((int[])(object)t);
		int[] d1 = ((int[])(object)Nat224.Create());
		Nat224.Copy((uint[])(object)(r_), (uint[])(object)(d1));
		int[] e1 = ((int[])(object)Nat224.Create());
		e1[0] = 1;
		int[] f1 = ((int[])(object)Nat224.Create());
		RP((uint[])(object)(nc_), (uint[])(object)(d1), (uint[])(object)(e1), (uint[])(object)(f1), (uint[])(object)(t_));
		int[] d0 = ((int[])(object)Nat224.Create());
		int[] e0 = ((int[])(object)Nat224.Create());
		for (int k = 1; k < 96; ++k) {
			Nat224.Copy((uint[])(object)(d1), (uint[])(object)(d0));
			Nat224.Copy((uint[])(object)(e1), (uint[])(object)(e0));
			RS((uint[])(object)(d1), (uint[])(object)(e1), (uint[])(object)(f1), (uint[])(object)(t_));
			if (Nat224.IsZero((uint[])(object)(d1))) {
				SecP224R1Field.Inv((uint[])(object)(e0), (uint[])(object)(t_));
				SecP224R1Field.Multiply((uint[])(object)(t_), (uint[])(object)(d0), (uint[])(object)(t_));
				return true;
			}
		}
		return false;
	}
}
