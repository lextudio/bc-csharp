namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;

public partial class SecT193FieldElement : global::Org.BouncyCastle.Math.EC.AbstractF2mFieldElement {
	protected internal long[] x;

	public SecT193FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.BitLength() > 193) {
			throw new System.ArgumentException("x value invalid for SecT193FieldElement");
		}
		this.x = ((long[])(object)SecT193Field.FromBigInteger(x));
	}

	public SecT193FieldElement() {
		this.x = ((long[])(object)Nat256.Create64());
	}

	protected internal SecT193FieldElement(ulong[] x) {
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
			return "SecT193Field";
		}
	}

	public override int FieldSize {
		get {
			return 193;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT193Field.Add(x, ((SecT193FieldElement)b).x, z);
		return new SecT193FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement AddOne() {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT193Field.AddOne(x, z);
		return new SecT193FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		// Addition and subtraction are the same in F2m
		return Add(b);
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT193Field.Multiply(x, ((SecT193FieldElement)b).x, z);
		return new SecT193FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement MultiplyMinusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		return MultiplyPlusProduct(b, x, y);
	}

	public override ECFieldElement MultiplyPlusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] bx = ((SecT193FieldElement)b).x;
		long[] xx = ((SecT193FieldElement)x).x;
		long[] yx = ((SecT193FieldElement)y).x;
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		SecT193Field.MultiplyAddToExt(ax, bx, tt);
		SecT193Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat256.Create64());
		SecT193Field.Reduce(tt, z);
		return new SecT193FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		return Multiply(b.Invert());
	}

	public override ECFieldElement Negate() {
		return this;
	}

	public override ECFieldElement Square() {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT193Field.Square(x, z);
		return new SecT193FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquareMinusProduct(ECFieldElement x, ECFieldElement y) {
		return SquarePlusProduct(x, y);
	}

	public override ECFieldElement SquarePlusProduct(ECFieldElement x, ECFieldElement y) {
		long[] ax = this.x;
		long[] xx = ((SecT193FieldElement)x).x;
		long[] yx = ((SecT193FieldElement)y).x;
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		SecT193Field.SquareAddToExt(ax, tt);
		SecT193Field.MultiplyAddToExt(xx, yx, tt);
		long[] z = ((long[])(object)Nat256.Create64());
		SecT193Field.Reduce(tt, z);
		return new SecT193FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement SquarePow(int pow) {
		if (pow < 1) {
			return this;
		}
		long[] z = ((long[])(object)Nat256.Create64());
		SecT193Field.SquareN(x, pow, z);
		return new SecT193FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement HalfTrace() {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT193Field.HalfTrace(x, z);
		return new SecT193FieldElement((ulong[])(object)(z));
	}

	public override bool HasFastTrace {
		get {
			return true;
		}
	}

	public override int Trace() {
		return SecT193Field.Trace(x);
	}

	public override ECFieldElement Invert() {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT193Field.Invert(x, z);
		return new SecT193FieldElement((ulong[])(object)(z));
	}

	public override ECFieldElement Sqrt() {
		long[] z = ((long[])(object)Nat256.Create64());
		SecT193Field.Sqrt(x, z);
		return new SecT193FieldElement((ulong[])(object)(z));
	}

	public virtual int Representation {
		get {
			return global::Org.BouncyCastle.Math.EC.F2mFieldElement.Tpb;
		}
	}

	public virtual int M {
		get {
			return 193;
		}
	}

	public virtual int K1 {
		get {
			return 15;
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
		if (!(other is SecT193FieldElement)) {
			return false;
		}
		SecT193FieldElement o = (SecT193FieldElement)other;
		return Nat256.Eq64((ulong[])(object)(x), (ulong[])(object)(o.x));
	}

	public override int GetHashCode() {
		return 1930015 ^ Arrays.HashCode(x, 0, 4);
	}
}
