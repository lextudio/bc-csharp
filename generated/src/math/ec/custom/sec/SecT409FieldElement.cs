namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat448 = Org.BouncyCastle.Math.Raw.Nat448;

public partial class SecT409FieldElement : global::Org.BouncyCastle.Math.EC.AbstractF2mFieldElement {
	protected internal long[] x;

	public SecT409FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.BitLength() > 409) {
			throw new System.ArgumentException("x value invalid for SecT409FieldElement");
		}
		this.x = ((long[])(object)SecT409Field.FromBigInteger(x));
	}

	public SecT409FieldElement() {
		this.x = ((long[])(object)Nat448.Create64());
	}

	protected internal SecT409FieldElement(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		this.x = x_;
	}

	//    public int bitLength()
	//    {
	//        return x.degree();
	//    }
	public override bool IsOne {
		get {
			return Nat448.IsOne64((ulong[])(object)(x));
		}
	}

	public override bool IsZero {
		get {
			return Nat448.IsZero64(x);
		}
	}

	public override bool TestBitZero() {
		return (x[0] & 1L) != 0L;
	}

	public override BigInteger ToBigInteger() {
		return Nat448.ToBigInteger64((ulong[])(object)(x));
	}

	public override string FieldName {
		get {
			return "SecT409Field";
		}
	}

	public override int FieldSize {
		get {
			return 409;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		long[] z = ((long[])(object)Nat448.Create64());
		SecT409Field.Add(x, ((SecT409FieldElement)b).x, z);
		return new SecT409FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		long[] z = ((long[])(object)Nat448.Create64());
		SecT409Field.AddOne(x, z);
		return new SecT409FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		// Addition and subtraction are the same in F2m
		return Add(b);
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		long[] z = ((long[])(object)Nat448.Create64());
		SecT409Field.Multiply(x, ((SecT409FieldElement)b).x, z);
		return new SecT409FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement MultiplyMinusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		return MultiplyPlusProduct(b, x, y);
	}

	public override ECFieldElement MultiplyPlusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] bx = ((SecT409FieldElement)b).x;
		long[] xx = ((SecT409FieldElement)x).x;
		long[] yx = ((SecT409FieldElement)y).x;
		long[] tt = ((long[])(object)Nat.Create64(13));
		SecT409Field.MultiplyAddToExt(ax, bx, tt);
		SecT409Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat448.Create64());
		SecT409Field.Reduce(tt, z);
		return new SecT409FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		return Multiply(b.Invert());
	}

	public override ECFieldElement Negate() {
		return this;
	}

	public override ECFieldElement Square() {
		long[] z = ((long[])(object)Nat448.Create64());
		SecT409Field.Square(x, z);
		return new SecT409FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquareMinusProduct(ECFieldElement x, ECFieldElement y) {
		return SquarePlusProduct(x, y);
	}

	public override ECFieldElement SquarePlusProduct(ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] xx = ((SecT409FieldElement)x).x;
		long[] yx = ((SecT409FieldElement)y).x;
		long[] tt = ((long[])(object)Nat.Create64(13));
		SecT409Field.SquareAddToExt(ax, tt);
		SecT409Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat448.Create64());
		SecT409Field.Reduce(tt, z);
		return new SecT409FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquarePow(int pow) {
		if (pow < 1) {
			return this;
		}
		long[] z = ((long[])(object)Nat448.Create64());
		SecT409Field.SquareN(x, pow, z);
		return new SecT409FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement HalfTrace() {
		long[] z = ((long[])(object)Nat448.Create64());
		SecT409Field.HalfTrace(x, z);
		return new SecT409FieldElement((ulong[])(object)(z));
	}

	public override bool HasFastTrace {
		get {
			return true;
		}
	}

	public override int Trace() {
		return SecT409Field.Trace(x);
	}

	public override ECFieldElement Invert() {
		long[] z = ((long[])(object)Nat448.Create64());
		SecT409Field.Invert(x, z);
		return new SecT409FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Sqrt() {
		long[] z = ((long[])(object)Nat448.Create64());
		SecT409Field.Sqrt(x, z);
		return new SecT409FieldElement((ulong[])(object)(z));
	}

	public virtual int Representation {
		get {
			return global::Org.BouncyCastle.Math.EC.F2mFieldElement.Tpb;
		}
	}

	public virtual int M {
		get {
			return 409;
		}
	}

	public virtual int K1 {
		get {
			return 87;
		}
	}

	public virtual int K2 {
		get {
			return 0;
		}
	}

	public virtual int K3 {
		get {
			return 0;
		}
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecT409FieldElement)) {
			return false;
		}
		SecT409FieldElement o = (SecT409FieldElement)other;
		return Nat448.Eq64((ulong[])(object)(x), (ulong[])(object)(o.x));
	}

	public override int GetHashCode() {
		return 4090087 ^ Arrays.HashCode(x, 0, 7);
	}
}
