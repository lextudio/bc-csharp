namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Nat576 = Org.BouncyCastle.Math.Raw.Nat576;

public partial class SecT571FieldElement : global::Org.BouncyCastle.Math.EC.AbstractF2mFieldElement {
	protected internal long[] x;

	public SecT571FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.BitLength() > 571) {
			throw new System.ArgumentException("x value invalid for SecT571FieldElement");
		}
		this.x = ((long[])(object)SecT571Field.FromBigInteger(x));
	}

	public SecT571FieldElement() {
		this.x = ((long[])(object)Nat576.Create64());
	}

	protected internal SecT571FieldElement(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		this.x = x_;
	}

	//    public int bitLength()
	//    {
	//        return x.degree();
	//    }
	public override bool IsOne {
		get {
			return Nat576.IsOne64((ulong[])(object)(x));
		}
	}

	public override bool IsZero {
		get {
			return Nat576.IsZero64(x);
		}
	}

	public override bool TestBitZero() {
		return (x[0] & 1L) != 0L;
	}

	public override BigInteger ToBigInteger() {
		return Nat576.ToBigInteger64((ulong[])(object)(x));
	}

	public override string FieldName {
		get {
			return "SecT571Field";
		}
	}

	public override int FieldSize {
		get {
			return 571;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		long[] z = ((long[])(object)Nat576.Create64());
		SecT571Field.Add(x, ((SecT571FieldElement)b).x, z);
		return new SecT571FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		long[] z = ((long[])(object)Nat576.Create64());
		SecT571Field.AddOne(x, z);
		return new SecT571FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		// Addition and subtraction are the same in F2m
		return Add(b);
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		long[] z = ((long[])(object)Nat576.Create64());
		SecT571Field.Multiply(x, ((SecT571FieldElement)b).x, z);
		return new SecT571FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement MultiplyMinusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		return MultiplyPlusProduct(b, x, y);
	}

	public override ECFieldElement MultiplyPlusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] bx = ((SecT571FieldElement)b).x;
		long[] xx = ((SecT571FieldElement)x).x;
		long[] yx = ((SecT571FieldElement)y).x;
		long[] tt = ((long[])(object)Nat576.CreateExt64());
		SecT571Field.MultiplyAddToExt(ax, bx, tt);
		SecT571Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat576.Create64());
		SecT571Field.Reduce(tt, z);
		return new SecT571FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		return Multiply(b.Invert());
	}

	public override ECFieldElement Negate() {
		return this;
	}

	public override ECFieldElement Square() {
		long[] z = ((long[])(object)Nat576.Create64());
		SecT571Field.Square(x, z);
		return new SecT571FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquareMinusProduct(ECFieldElement x, ECFieldElement y) {
		return SquarePlusProduct(x, y);
	}

	public override ECFieldElement SquarePlusProduct(ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] xx = ((SecT571FieldElement)x).x;
		long[] yx = ((SecT571FieldElement)y).x;
		long[] tt = ((long[])(object)Nat576.CreateExt64());
		SecT571Field.SquareAddToExt(ax, tt);
		SecT571Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat576.Create64());
		SecT571Field.Reduce(tt, z);
		return new SecT571FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquarePow(int pow) {
		if (pow < 1) {
			return this;
		}
		long[] z = ((long[])(object)Nat576.Create64());
		SecT571Field.SquareN(x, pow, z);
		return new SecT571FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement HalfTrace() {
		long[] z = ((long[])(object)Nat576.Create64());
		SecT571Field.HalfTrace(x, z);
		return new SecT571FieldElement((ulong[])(object)(z));
	}

	public override bool HasFastTrace {
		get {
			return true;
		}
	}

	public override int Trace() {
		return SecT571Field.Trace(x);
	}

	public override ECFieldElement Invert() {
		long[] z = ((long[])(object)Nat576.Create64());
		SecT571Field.Invert(x, z);
		return new SecT571FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Sqrt() {
		long[] z = ((long[])(object)Nat576.Create64());
		SecT571Field.Sqrt(x, z);
		return new SecT571FieldElement((ulong[])(object)(z));
	}

	public virtual int Representation {
		get {
			return global::Org.BouncyCastle.Math.EC.F2mFieldElement.Ppb;
		}
	}

	public virtual int M {
		get {
			return 571;
		}
	}

	public virtual int K1 {
		get {
			return 2;
		}
	}

	public virtual int K2 {
		get {
			return 5;
		}
	}

	public virtual int K3 {
		get {
			return 10;
		}
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is SecT571FieldElement)) {
			return false;
		}
		SecT571FieldElement o = (SecT571FieldElement)other;
		return Nat576.Eq64((ulong[])(object)(x), (ulong[])(object)(o.x));
	}

	public override int GetHashCode() {
		return 5711052 ^ Arrays.HashCode(x, 0, 9);
	}
}
