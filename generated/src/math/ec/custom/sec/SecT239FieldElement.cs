namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;

public partial class SecT239FieldElement : global::Org.BouncyCastle.Math.EC.AbstractF2mFieldElement {
	protected internal long[] x;

	public SecT239FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.BitLength() > 239) {
			throw new System.ArgumentException("x value invalid for SecT239FieldElement");
		}
		this.x = ((long[])(object)SecT239Field.FromBigInteger(x));
	}

	public SecT239FieldElement() {
		this.x = ((long[])(object)Nat256.Create64());
	}

	protected internal SecT239FieldElement(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		this.x = x_;
	}

	//    public int bitLength()
	//    {
	//        return x.degree();
	//    }
	public override bool IsOne {
		get {
			return Nat256.IsOne64((ulong[])(object)(x));
		}
	}

	public override bool IsZero {
		get {
			return Nat256.IsZero64(x);
		}
	}

	public override bool TestBitZero() {
		return (x[0] & 1L) != 0L;
	}

	public override BigInteger ToBigInteger() {
		return Nat256.ToBigInteger64((ulong[])(object)(x));
	}

	public override string FieldName {
		get {
			return "SecT239Field";
		}
	}

	public override int FieldSize {
		get {
			return 239;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT239Field.Add(x, ((SecT239FieldElement)b).x, z);
		return new SecT239FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT239Field.AddOne(x, z);
		return new SecT239FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		// Addition and subtraction are the same in F2m
		return Add(b);
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT239Field.Multiply(x, ((SecT239FieldElement)b).x, z);
		return new SecT239FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement MultiplyMinusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		return MultiplyPlusProduct(b, x, y);
	}

	public override ECFieldElement MultiplyPlusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] bx = ((SecT239FieldElement)b).x;
		long[] xx = ((SecT239FieldElement)x).x;
		long[] yx = ((SecT239FieldElement)y).x;
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		SecT239Field.MultiplyAddToExt(ax, bx, tt);
		SecT239Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat256.Create64());
		SecT239Field.Reduce(tt, z);
		return new SecT239FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		return Multiply(b.Invert());
	}

	public override ECFieldElement Negate() {
		return this;
	}

	public override ECFieldElement Square() {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT239Field.Square(x, z);
		return new SecT239FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquareMinusProduct(ECFieldElement x, ECFieldElement y) {
		return SquarePlusProduct(x, y);
	}

	public override ECFieldElement SquarePlusProduct(ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] xx = ((SecT239FieldElement)x).x;
		long[] yx = ((SecT239FieldElement)y).x;
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		SecT239Field.SquareAddToExt(ax, tt);
		SecT239Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat256.Create64());
		SecT239Field.Reduce(tt, z);
		return new SecT239FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquarePow(int pow) {
		if (pow < 1) {
			return this;
		}
		long[] z = ((long[])(object)Nat256.Create64());
		SecT239Field.SquareN(x, pow, z);
		return new SecT239FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement HalfTrace() {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT239Field.HalfTrace(x, z);
		return new SecT239FieldElement((ulong[])(object)(z));
	}

	public override bool HasFastTrace {
		get {
			return true;
		}
	}

	public override int Trace() {
		return SecT239Field.Trace(x);
	}

	public override ECFieldElement Invert() {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT239Field.Invert(x, z);
		return new SecT239FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Sqrt() {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT239Field.Sqrt(x, z);
		return new SecT239FieldElement((ulong[])(object)(z));
	}

	public virtual int Representation {
		get {
			return global::Org.BouncyCastle.Math.EC.F2mFieldElement.Tpb;
		}
	}

	public virtual int M {
		get {
			return 239;
		}
	}

	public virtual int K1 {
		get {
			return 158;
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
		if (!(other is SecT239FieldElement)) {
			return false;
		}
		SecT239FieldElement o = (SecT239FieldElement)other;
		return Nat256.Eq64((ulong[])(object)(x), (ulong[])(object)(o.x));
	}

	public override int GetHashCode() {
		return 23900158 ^ Arrays.HashCode(x, 0, 4);
	}
}
