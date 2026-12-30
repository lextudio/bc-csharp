namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Nat128 = Org.BouncyCastle.Math.Raw.Nat128;

public partial class SecT113FieldElement : global::Org.BouncyCastle.Math.EC.AbstractF2mFieldElement {
	protected internal long[] x;

	public SecT113FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.BitLength() > 113) {
			throw new System.ArgumentException("x value invalid for SecT113FieldElement");
		}
		this.x = ((long[])(object)SecT113Field.FromBigInteger(x));
	}

	public SecT113FieldElement() {
		this.x = ((long[])(object)Nat128.Create64());
	}

	protected internal SecT113FieldElement(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		this.x = x_;
	}

	//    public int bitLength()
	//    {
	//        return x.degree();
	//    }
	public override bool IsOne {
		get {
			return Nat128.IsOne64((ulong[])(object)(x));
		}
	}

	public override bool IsZero {
		get {
			return Nat128.IsZero64(x);
		}
	}

	public override bool TestBitZero() {
		return (x[0] & 1L) != 0L;
	}

	public override BigInteger ToBigInteger() {
		return Nat128.ToBigInteger64((ulong[])(object)(x));
	}

	public override string FieldName {
		get {
			return "SecT113Field";
		}
	}

	public override int FieldSize {
		get {
			return 113;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		long[] z = ((long[])(object)Nat128.Create64());
		SecT113Field.Add(x, ((SecT113FieldElement)b).x, z);
		return new SecT113FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		long[] z = ((long[])(object)Nat128.Create64());
		SecT113Field.AddOne(x, z);
		return new SecT113FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		// Addition and subtraction are the same in F2m
		return Add(b);
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		long[] z = ((long[])(object)Nat128.Create64());
		SecT113Field.Multiply(x, ((SecT113FieldElement)b).x, z);
		return new SecT113FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement MultiplyMinusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		return MultiplyPlusProduct(b, x, y);
	}

	public override ECFieldElement MultiplyPlusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] bx = ((SecT113FieldElement)b).x;
		long[] xx = ((SecT113FieldElement)x).x;
		long[] yx = ((SecT113FieldElement)y).x;
		long[] tt = ((long[])(object)Nat128.CreateExt64());
		SecT113Field.MultiplyAddToExt(ax, bx, tt);
		SecT113Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat128.Create64());
		SecT113Field.Reduce(tt, z);
		return new SecT113FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		return Multiply(b.Invert());
	}

	public override ECFieldElement Negate() {
		return this;
	}

	public override ECFieldElement Square() {
		long[] z = ((long[])(object)Nat128.Create64());
		SecT113Field.Square(x, z);
		return new SecT113FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquareMinusProduct(ECFieldElement x, ECFieldElement y) {
		return SquarePlusProduct(x, y);
	}

	public override ECFieldElement SquarePlusProduct(ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] xx = ((SecT113FieldElement)x).x;
		long[] yx = ((SecT113FieldElement)y).x;
		long[] tt = ((long[])(object)Nat128.CreateExt64());
		SecT113Field.SquareAddToExt(ax, tt);
		SecT113Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat128.Create64());
		SecT113Field.Reduce(tt, z);
		return new SecT113FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquarePow(int pow) {
		if (pow < 1) {
			return this;
		}
		long[] z = ((long[])(object)Nat128.Create64());
		SecT113Field.SquareN(x, pow, z);
		return new SecT113FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement HalfTrace() {
		long[] z = ((long[])(object)Nat128.Create64());
		SecT113Field.HalfTrace(x, z);
		return new SecT113FieldElement((ulong[])(object)(z));
	}

	public override bool HasFastTrace {
		get {
			return true;
		}
	}

	public override int Trace() {
		return SecT113Field.Trace(x);
	}

	public override ECFieldElement Invert() {
		long[] z = ((long[])(object)Nat128.Create64());
		SecT113Field.Invert(x, z);
		return new SecT113FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Sqrt() {
		long[] z = ((long[])(object)Nat128.Create64());
		SecT113Field.Sqrt(x, z);
		return new SecT113FieldElement((ulong[])(object)(z));
	}

	public virtual int Representation {
		get {
			return global::Org.BouncyCastle.Math.EC.F2mFieldElement.Tpb;
		}
	}

	public virtual int M {
		get {
			return 113;
		}
	}

	public virtual int K1 {
		get {
			return 9;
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
		if (!(other is SecT113FieldElement)) {
			return false;
		}
		SecT113FieldElement o = (SecT113FieldElement)other;
		return Nat128.Eq64((ulong[])(object)(x), (ulong[])(object)(o.x));
	}

	public override int GetHashCode() {
		return 113009 ^ Arrays.HashCode(x, 0, 2);
	}
}
