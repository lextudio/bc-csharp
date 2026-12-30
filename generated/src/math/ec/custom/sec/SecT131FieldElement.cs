namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat192 = Org.BouncyCastle.Math.Raw.Nat192;

public partial class SecT131FieldElement : global::Org.BouncyCastle.Math.EC.AbstractF2mFieldElement {
	protected internal long[] x;

	public SecT131FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.BitLength() > 131) {
			throw new System.ArgumentException("x value invalid for SecT131FieldElement");
		}
		this.x = ((long[])(object)SecT131Field.FromBigInteger(x));
	}

	public SecT131FieldElement() {
		this.x = ((long[])(object)Nat192.Create64());
	}

	protected internal SecT131FieldElement(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		this.x = x_;
	}

	//    public int bitLength()
	//    {
	//        return x.degree();
	//    }
	public override bool IsOne {
		get {
			return Nat192.IsOne64((ulong[])(object)(x));
		}
	}

	public override bool IsZero {
		get {
			return Nat192.IsZero64(x);
		}
	}

	public override bool TestBitZero() {
		return (x[0] & 1L) != 0L;
	}

	public override BigInteger ToBigInteger() {
		return Nat192.ToBigInteger64((ulong[])(object)(x));
	}

	public override string FieldName {
		get {
			return "SecT131Field";
		}
	}

	public override int FieldSize {
		get {
			return 131;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		long[] z = ((long[])(object)Nat192.Create64());
		SecT131Field.Add(x, ((SecT131FieldElement)b).x, z);
		return new SecT131FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		long[] z = ((long[])(object)Nat192.Create64());
		SecT131Field.AddOne(x, z);
		return new SecT131FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		// Addition and subtraction are the same in F2m
		return Add(b);
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		long[] z = ((long[])(object)Nat192.Create64());
		SecT131Field.Multiply(x, ((SecT131FieldElement)b).x, z);
		return new SecT131FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement MultiplyMinusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		return MultiplyPlusProduct(b, x, y);
	}

	public override ECFieldElement MultiplyPlusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] bx = ((SecT131FieldElement)b).x;
		long[] xx = ((SecT131FieldElement)x).x;
		long[] yx = ((SecT131FieldElement)y).x;
		long[] tt = ((long[])(object)Nat.Create64(5));
		SecT131Field.MultiplyAddToExt(ax, bx, tt);
		SecT131Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat192.Create64());
		SecT131Field.Reduce(tt, z);
		return new SecT131FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		return Multiply(b.Invert());
	}

	public override ECFieldElement Negate() {
		return this;
	}

	public override ECFieldElement Square() {
		long[] z = ((long[])(object)Nat192.Create64());
		SecT131Field.Square(x, z);
		return new SecT131FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquareMinusProduct(ECFieldElement x, ECFieldElement y) {
		return SquarePlusProduct(x, y);
	}

	public override ECFieldElement SquarePlusProduct(ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] xx = ((SecT131FieldElement)x).x;
		long[] yx = ((SecT131FieldElement)y).x;
		long[] tt = ((long[])(object)Nat.Create64(5));
		SecT131Field.SquareAddToExt(ax, tt);
		SecT131Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat192.Create64());
		SecT131Field.Reduce(tt, z);
		return new SecT131FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquarePow(int pow) {
		if (pow < 1) {
			return this;
		}
		long[] z = ((long[])(object)Nat192.Create64());
		SecT131Field.SquareN(x, pow, z);
		return new SecT131FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement HalfTrace() {
		long[] z = ((long[])(object)Nat192.Create64());
		SecT131Field.HalfTrace(x, z);
		return new SecT131FieldElement((ulong[])(object)(z));
	}

	public override bool HasFastTrace {
		get {
			return true;
		}
	}

	public override int Trace() {
		return SecT131Field.Trace(x);
	}

	public override ECFieldElement Invert() {
		long[] z = ((long[])(object)Nat192.Create64());
		SecT131Field.Invert(x, z);
		return new SecT131FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Sqrt() {
		long[] z = ((long[])(object)Nat192.Create64());
		SecT131Field.Sqrt(x, z);
		return new SecT131FieldElement((ulong[])(object)(z));
	}

	public virtual int Representation {
		get {
			return global::Org.BouncyCastle.Math.EC.F2mFieldElement.Ppb;
		}
	}

	public virtual int M {
		get {
			return 131;
		}
	}

	public virtual int K1 {
		get {
			return 2;
		}
	}

	public virtual int K2 {
		get {
			return 3;
		}
	}

	public virtual int K3 {
		get {
			return 8;
		}
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecT131FieldElement)) {
			return false;
		}
		SecT131FieldElement o = (SecT131FieldElement)other;
		return Nat192.Eq64((ulong[])(object)(x), (ulong[])(object)(o.x));
	}

	public override int GetHashCode() {
		return 131832 ^ Arrays.HashCode(x, 0, 3);
	}
}
