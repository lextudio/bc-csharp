namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Integers = Org.BouncyCastle.Utilities.Integers;

public abstract partial class ECFieldElement : IECConstants {
	public abstract BigInteger ToBigInteger();

	public abstract string FieldName { get; }

	public abstract int FieldSize { get; }

	public abstract ECFieldElement Add(ECFieldElement b);

	public abstract ECFieldElement AddOne();

	public abstract ECFieldElement Subtract(ECFieldElement b);

	public abstract ECFieldElement Multiply(ECFieldElement b);

	public abstract ECFieldElement Divide(ECFieldElement b);

	public abstract ECFieldElement Negate();

	public abstract ECFieldElement Square();

	public abstract ECFieldElement Invert();

	public abstract ECFieldElement Sqrt();

	public ECFieldElement() {
	}

	public virtual int BitLength {
		get {
			return ToBigInteger().BitLength();
		}
	}

	public virtual bool IsOne {
		get {
			return BitLength == 1;
		}
	}

	public virtual bool IsZero {
		get {
			return 0 == ToBigInteger().Signum();
		}
	}

	public virtual ECFieldElement MultiplyMinusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		return Multiply(b).Subtract(x.Multiply(y));
	}

	public virtual ECFieldElement MultiplyPlusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		return Multiply(b).Add(x.Multiply(y));
	}

	public virtual ECFieldElement SquareMinusProduct(ECFieldElement x, ECFieldElement y) {
		return Square().Subtract(x.Multiply(y));
	}

	public virtual ECFieldElement SquarePlusProduct(ECFieldElement x, ECFieldElement y) {
		return Square().Add(x.Multiply(y));
	}

	public virtual ECFieldElement SquarePow(int pow) {
		ECFieldElement r = this;
		for (int i = 0; i < pow; ++i) {
			r = r.Square();
		}
		return r;
	}

	public virtual bool TestBitZero() {
		return ToBigInteger().TestBit(0);
	}

	public override string ToString() {
		return ToBigInteger().ToString(16);
	}

	public virtual byte[] GetEncoded() {
		byte[] buf = new byte[GetEncodedLength()];
		EncodeTo(buf, 0);
		return buf;
	}

	public virtual int GetEncodedLength() {
		return (FieldSize + 7) / 8;
	}

	public virtual void EncodeTo(byte[] buf, int off) {
		BigIntegers.AsUnsignedByteArray(ToBigInteger(), buf, off, GetEncodedLength());
	}
}

public abstract partial class AbstractFpFieldElement : ECFieldElement {
}

public partial class FpFieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	internal BigInteger q;

	internal BigInteger r;

	internal BigInteger x;

	internal static BigInteger CalculateResidue(BigInteger p) {
		int bitLength = p.BitLength();
		if (bitLength >= 96) {
			BigInteger firstWord = p.ShiftRight(bitLength - 64);
			if (firstWord.LongValue() == -1L) {
				return IECConstants.ONE.ShiftLeft(bitLength).Subtract(p);
			}
		}
		return null;
	}

	internal FpFieldElement(BigInteger q, BigInteger r, BigInteger x) {
		this.q = q;
		this.r = r;
		this.x = x;
	}

	public override BigInteger ToBigInteger() {
		return x;
	}

	/*
	 * return the field name for this field.
	 *
	 * @return the string "Fp".
	 */
	public override string FieldName {
		get {
			return "Fp";
		}
	}

	public override int FieldSize {
		get {
			return q.BitLength();
		}
	}

	public virtual BigInteger Q {
		get {
			return q;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModAdd(x, b.ToBigInteger()));
	}

	public override ECFieldElement AddOne() {
		BigInteger x2 = x.Add(IECConstants.ONE);
		if (x2.CompareTo(q) == 0) {
			x2 = IECConstants.ZERO;
		}
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, x2);
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModSubtract(x, b.ToBigInteger()));
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModMult(x, b.ToBigInteger()));
	}

	public override ECFieldElement MultiplyMinusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		BigInteger ax = this.x;
		BigInteger bx = b.ToBigInteger();
		BigInteger xx = x.ToBigInteger();
		BigInteger yx = y.ToBigInteger();
		BigInteger ab = ax.Multiply(bx);
		BigInteger xy = xx.Multiply(yx);
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModReduce(ab.Subtract(xy)));
	}

	public override ECFieldElement MultiplyPlusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		BigInteger ax = this.x;
		BigInteger bx = b.ToBigInteger();
		BigInteger xx = x.ToBigInteger();
		BigInteger yx = y.ToBigInteger();
		BigInteger ab = ax.Multiply(bx);
		BigInteger xy = xx.Multiply(yx);
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModReduce(ab.Add(xy)));
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModMult(x, ModInverse(b.ToBigInteger())));
	}

	public override ECFieldElement Negate() {
		return x.Signum() == 0 ? this : new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, q.Subtract(x));
	}

	public override ECFieldElement Square() {
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModMult(x, x));
	}

	public override ECFieldElement SquareMinusProduct(ECFieldElement x, ECFieldElement y) {
		BigInteger ax = this.x;
		BigInteger xx = x.ToBigInteger();
		BigInteger yx = y.ToBigInteger();
		BigInteger aa = ax.Multiply(ax);
		BigInteger xy = xx.Multiply(yx);
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModReduce(aa.Subtract(xy)));
	}

	public override ECFieldElement SquarePlusProduct(ECFieldElement x, ECFieldElement y) {
		BigInteger ax = this.x;
		BigInteger xx = x.ToBigInteger();
		BigInteger yx = y.ToBigInteger();
		BigInteger aa = ax.Multiply(ax);
		BigInteger xy = xx.Multiply(yx);
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModReduce(aa.Add(xy)));
	}

	public override ECFieldElement Invert() {
		// TODO Modular inversion can be faster for a (Generalized) Mersenne Prime.
		return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModInverse(x));
	}

	// D.1.4 91
	/*
	 * return a sqrt root - the routine verifies that the calculation
	 * returns the right value - if none exists it returns null.
	 */
	public override ECFieldElement Sqrt() {
		if (this.IsZero || this.IsOne) {
			return this;
		}
		if (!q.TestBit(0)) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("not done yet");
		}
		// note: even though this class implements ECConstants don't be tempted to
		// remove the explicit declaration, some J2ME environments don't cope.
		if (q.TestBit(1)) {
			BigInteger e = q.ShiftRight(2).Add(IECConstants.ONE);
			return CheckSqrt(new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, x.ModPow(e, q)));
		}
		if (q.TestBit(2)) {
			BigInteger t1 = x.ModPow(q.ShiftRight(3), q);
			BigInteger t2 = ModMult(t1, x);
			BigInteger t3 = ModMult(t2, t1);
			if (t3.Equals(IECConstants.ONE)) {
				return CheckSqrt(new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, t2));
			}
			// TODO This is constant and could be precomputed
			BigInteger t4 = IECConstants.TWO.ModPow(q.ShiftRight(2), q);
			BigInteger y = ModMult(t2, t4);
			return CheckSqrt(new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, y));
		}
		// q == 8m + 1
		BigInteger legendreExponent = q.ShiftRight(1);
		if (!(x.ModPow(legendreExponent, q).Equals(IECConstants.ONE))) {
			return null;
		}
		BigInteger X = this.x;
		BigInteger fourX = ModDouble(ModDouble(X));
		BigInteger k = legendreExponent.Add(IECConstants.ONE);
		BigInteger qMinusOne = q.Subtract(IECConstants.ONE);
		BigInteger U;
		BigInteger V;
		System.Random rand = new System.Random();
		do {
			BigInteger P;
			do {
				P = new BigInteger(q.BitLength(), rand);
			} while (P.CompareTo(q) >= 0 || !ModReduce(P.Multiply(P).Subtract(fourX)).ModPow(legendreExponent, q).Equals(qMinusOne));
			BigInteger[] result = LucasSequence(P, X, k);
			U = result[0];
			V = result[1];
			if (ModMult(V, V).Equals(fourX)) {
				return new global::Org.BouncyCastle.Math.EC.FpFieldElement(q, r, ModHalfAbs(V));
			}
		} while (U.Equals(IECConstants.ONE) || U.Equals(qMinusOne));
		return null;
	}

	internal ECFieldElement CheckSqrt(ECFieldElement z) {
		return z.Square().Equals(this) ? z : null;
	}

	internal BigInteger[] LucasSequence(BigInteger P, BigInteger Q, BigInteger k) {
		// TODO Research and apply "common-multiplicand multiplication here"
		int n = k.BitLength();
		int s = k.GetLowestSetBit();
		// assert k.testBit(s);
		BigInteger Uh = IECConstants.ONE;
		BigInteger Vl = IECConstants.TWO;
		BigInteger Vh = P;
		BigInteger Ql = IECConstants.ONE;
		BigInteger Qh = IECConstants.ONE;
		for (int j = n - 1; j >= s + 1; --j) {
			Ql = ModMult(Ql, Qh);
			if (k.TestBit(j)) {
				Qh = ModMult(Ql, Q);
				Uh = ModMult(Uh, Vh);
				Vl = ModReduce(Vh.Multiply(Vl).Subtract(P.Multiply(Ql)));
				Vh = ModReduce(Vh.Multiply(Vh).Subtract(Qh.ShiftLeft(1)));
			}
			else {
				Qh = Ql;
				Uh = ModReduce(Uh.Multiply(Vl).Subtract(Ql));
				Vh = ModReduce(Vh.Multiply(Vl).Subtract(P.Multiply(Ql)));
				Vl = ModReduce(Vl.Multiply(Vl).Subtract(Ql.ShiftLeft(1)));
			}
		}
		Ql = ModMult(Ql, Qh);
		Qh = ModMult(Ql, Q);
		Uh = ModReduce(Uh.Multiply(Vl).Subtract(Ql));
		Vl = ModReduce(Vh.Multiply(Vl).Subtract(P.Multiply(Ql)));
		Ql = ModMult(Ql, Qh);
		for (int j = 1; j <= s; ++j) {
			Uh = ModMult(Uh, Vl);
			Vl = ModReduce(Vl.Multiply(Vl).Subtract(Ql.ShiftLeft(1)));
			Ql = ModMult(Ql, Ql);
		}
		return new BigInteger[] { Uh, Vl };
	}

	protected virtual BigInteger ModAdd(BigInteger x1, BigInteger x2) {
		BigInteger x3 = x1.Add(x2);
		if (x3.CompareTo(q) >= 0) {
			x3 = x3.Subtract(q);
		}
		return x3;
	}

	protected virtual BigInteger ModDouble(BigInteger x) {
		BigInteger _2x = x.ShiftLeft(1);
		if (_2x.CompareTo(q) >= 0) {
			_2x = _2x.Subtract(q);
		}
		return _2x;
	}

	protected virtual BigInteger ModHalf(BigInteger x) {
		if (x.TestBit(0)) {
			x = q.Add(x);
		}
		return x.ShiftRight(1);
	}

	protected virtual BigInteger ModHalfAbs(BigInteger x) {
		if (x.TestBit(0)) {
			x = q.Subtract(x);
		}
		return x.ShiftRight(1);
	}

	protected virtual BigInteger ModInverse(BigInteger x) {
		return BigIntegers.ModOddInverse(q, x);
	}

	protected virtual BigInteger ModMult(BigInteger x1, BigInteger x2) {
		return ModReduce(x1.Multiply(x2));
	}

	protected virtual BigInteger ModReduce(BigInteger x) {
		if (r != null) {
			bool negative = x.Signum() < 0;
			if (negative) {
				x = x.Abs();
			}
			int qLen = q.BitLength();
			bool rIsOne = r.Equals(IECConstants.ONE);
			while (x.BitLength() > (qLen + 1)) {
				BigInteger u = x.ShiftRight(qLen);
				BigInteger v = x.Subtract(u.ShiftLeft(qLen));
				if (!rIsOne) {
					u = u.Multiply(r);
				}
				x = u.Add(v);
			}
			while (x.CompareTo(q) >= 0) {
				x = x.Subtract(q);
			}
			if (negative && x.Signum() != 0) {
				x = q.Subtract(x);
			}
		}
		else {
			x = x.Mod(q);
		}
		return x;
	}

	protected virtual BigInteger ModSubtract(BigInteger x1, BigInteger x2) {
		BigInteger x3 = x1.Subtract(x2);
		if (x3.Signum() < 0) {
			x3 = x3.Add(q);
		}
		return x3;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is global::Org.BouncyCastle.Math.EC.FpFieldElement)) {
			return false;
		}
		global::Org.BouncyCastle.Math.EC.FpFieldElement o = (global::Org.BouncyCastle.Math.EC.FpFieldElement)other;
		return q.Equals(o.q) && x.Equals(o.x);
	}

	public override int GetHashCode() {
		return q.GetHashCode() ^ x.GetHashCode();
	}
}

public abstract partial class AbstractF2mFieldElement : ECFieldElement {
	public virtual ECFieldElement HalfTrace() {
		int m = this.FieldSize;
		if ((m & 1) == 0) {
			throw new System.InvalidOperationException("Half-trace only defined for odd m");
		}
		//            ECFieldElement ht = this;
		//            for (int i = 1; i < m; i += 2)
		//            {
		//                ht = ht.squarePow(2).add(this);
		//            }
		int n = (m + 1) >>> 1;
		int k = Integers.BitLength(n) - 1;
		int nk = 1;
		ECFieldElement ht = this;
		while (k > 0) {
			ht = ht.SquarePow(nk << 1).Add(ht);
			nk = n >>> --k;
			if (0 != (nk & 1)) {
				ht = ht.SquarePow(2).Add(this);
			}
		}
		return ht;
	}

	public virtual bool HasFastTrace {
		get {
			return false;
		}
	}

	public virtual int Trace() {
		int m = this.FieldSize;
		//            ECFieldElement tr = this;
		//            for (int i = 1; i < m; ++i)
		//            {
		//                tr = tr.square().add(this);
		//            }
		int k = Integers.BitLength(m) - 1;
		int mk = 1;
		ECFieldElement tr = this;
		while (k > 0) {
			tr = tr.SquarePow(mk).Add(tr);
			mk = m >>> --k;
			if (0 != (mk & 1)) {
				tr = tr.Square().Add(this);
			}
		}
		if (tr.IsZero) {
			return 0;
		}
		if (tr.IsOne) {
			return 1;
		}
		throw new System.InvalidOperationException("Internal error in trace calculation");
	}
}

/*
 * Class representing the Elements of the finite field
 * <code>F<sub>2<sup>m</sup></sub></code> in polynomial basis (PB)
 * representation. Both trinomial (TPB) and pentanomial (PPB) polynomial
 * basis representations are supported. Gaussian normal basis (GNB)
 * representation is not supported.
 */
public partial class F2mFieldElement : global::Org.BouncyCastle.Math.EC.AbstractF2mFieldElement {
	/*
	 * Indicates gaussian normal basis representation (GNB). Number chosen
	 * according to X9.62. GNB is not implemented at present.
	 */
	public const int Gnb = 1;

	/*
	 * Indicates trinomial basis representation (TPB). Number chosen
	 * according to X9.62.
	 */
	public const int Tpb = 2;

	/*
	 * Indicates pentanomial basis representation (PPB). Number chosen
	 * according to X9.62.
	 */
	public const int Ppb = 3;

	/*
	 * TPB or PPB.
	 */
	internal int representation;

	/*
	 * The exponent <code>m</code> of <code>F<sub>2<sup>m</sup></sub></code>.
	 */
	internal int m;

	internal int[] ks;

	/*
	 * The <code>LongArray</code> holding the bits.
	 */
	internal LongArray x;

	internal F2mFieldElement(int m, int[] ks, LongArray x) {
		this.m = m;
		this.representation = (ks.Length == 1) ? Tpb : Ppb;
		this.ks = ks;
		this.x = x;
	}

	public override int BitLength {
		get {
			return x.Degree();
		}
	}

	public override bool IsOne {
		get {
			return x.IsOne();
		}
	}

	public override bool IsZero {
		get {
			return x.IsZero();
		}
	}

	public override bool TestBitZero() {
		return x.TestBitZero();
	}

	public override BigInteger ToBigInteger() {
		return x.ToBigInteger();
	}

	public override string FieldName {
		get {
			return "F2m";
		}
	}

	public override int FieldSize {
		get {
			return m;
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		// No check performed here for performance reasons. Instead the
		// elements involved are checked in ECPoint.F2m
		// checkFieldElements(this, b);
		LongArray iarrClone = (LongArray)this.x.Clone();
		global::Org.BouncyCastle.Math.EC.F2mFieldElement bF2m = (global::Org.BouncyCastle.Math.EC.F2mFieldElement)b;
		iarrClone.AddShiftedByWords(bF2m.x, 0);
		return new global::Org.BouncyCastle.Math.EC.F2mFieldElement(m, ks, iarrClone);
	}

	public override ECFieldElement AddOne() {
		return new global::Org.BouncyCastle.Math.EC.F2mFieldElement(m, ks, x.AddOne());
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		// Addition and subtraction are the same in F2m
		return Add(b);
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		// Right-to-left comb multiplication in the LongArray
		// Input: Binary polynomials a(z) and b(z) of degree at most m-1
		// Output: c(z) = a(z) * b(z) mod f(z)
		// No check performed here for performance reasons. Instead the
		// elements involved are checked in ECPoint.F2m
		// checkFieldElements(this, b);
		return new global::Org.BouncyCastle.Math.EC.F2mFieldElement(m, ks, x.ModMultiply(((global::Org.BouncyCastle.Math.EC.F2mFieldElement)b).x, m, ks));
	}

	public override ECFieldElement MultiplyMinusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		return MultiplyPlusProduct(b, x, y);
	}

	public override ECFieldElement MultiplyPlusProduct(ECFieldElement b, ECFieldElement x, ECFieldElement y) {
		LongArray ax = this.x;
		LongArray bx = ((global::Org.BouncyCastle.Math.EC.F2mFieldElement)b).x;
		LongArray xx = ((global::Org.BouncyCastle.Math.EC.F2mFieldElement)x).x;
		LongArray yx = ((global::Org.BouncyCastle.Math.EC.F2mFieldElement)y).x;
		LongArray ab = ax.Multiply(bx, m, ks);
		LongArray xy = xx.Multiply(yx, m, ks);
		if (ab == ax || ab == bx) {
			ab = (LongArray)ab.Clone();
		}
		ab.AddShiftedByWords(xy, 0);
		ab.Reduce(m, ks);
		return new global::Org.BouncyCastle.Math.EC.F2mFieldElement(m, ks, ab);
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		// There may be more efficient implementations
		ECFieldElement bInv = b.Invert();
		return Multiply(bInv);
	}

	public override ECFieldElement Negate() {
		// -x == x holds for all x in F2m
		return this;
	}

	public override ECFieldElement Square() {
		return new global::Org.BouncyCastle.Math.EC.F2mFieldElement(m, ks, x.ModSquare(m, ks));
	}

	public override ECFieldElement SquareMinusProduct(ECFieldElement x, ECFieldElement y) {
		return SquarePlusProduct(x, y);
	}

	public override ECFieldElement SquarePlusProduct(ECFieldElement x, ECFieldElement y) {
		LongArray ax = this.x;
		LongArray xx = ((global::Org.BouncyCastle.Math.EC.F2mFieldElement)x).x;
		LongArray yx = ((global::Org.BouncyCastle.Math.EC.F2mFieldElement)y).x;
		LongArray aa = ax.Square(m, ks);
		LongArray xy = xx.Multiply(yx, m, ks);
		if (aa == ax) {
			aa = (LongArray)aa.Clone();
		}
		aa.AddShiftedByWords(xy, 0);
		aa.Reduce(m, ks);
		return new global::Org.BouncyCastle.Math.EC.F2mFieldElement(m, ks, aa);
	}

	public override ECFieldElement SquarePow(int pow) {
		return pow < 1 ? this : new global::Org.BouncyCastle.Math.EC.F2mFieldElement(m, ks, x.ModSquareN(pow, m, ks));
	}

	public override ECFieldElement Invert() {
		return new global::Org.BouncyCastle.Math.EC.F2mFieldElement(this.m, this.ks, this.x.ModInverse(m, ks));
	}

	public override ECFieldElement Sqrt() {
		return (x.IsZero() || x.IsOne()) ? this : SquarePow(m - 1);
	}

	/*
	 * @return the representation of the field
	 * <code>F<sub>2<sup>m</sup></sub></code>, either of
	 * TPB (trinomial
	 * basis representation) or
	 * PPB (pentanomial
	 * basis representation).
	 */
	public virtual int Representation {
		get {
			return this.representation;
		}
	}

	/*
	 * @return the degree <code>m</code> of the reduction polynomial
	 * <code>f(z)</code>.
	 */
	public virtual int M {
		get {
			return this.m;
		}
	}

	/*
	 * @return TPB: The integer <code>k</code> where <code>x<sup>m</sup> +
	 * x<sup>k</sup> + 1</code> represents the reduction polynomial
	 * <code>f(z)</code>.<br>
	 * PPB: The integer <code>k1</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.<br>
	 */
	public virtual int K1 {
		get {
			return this.ks[0];
		}
	}

	/*
	 * @return TPB: Always returns <code>0</code><br>
	 * PPB: The integer <code>k2</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.<br>
	 */
	public virtual int K2 {
		get {
			return this.ks.Length >= 2 ? this.ks[1] : 0;
		}
	}

	/*
	 * @return TPB: Always set to <code>0</code><br>
	 * PPB: The integer <code>k3</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.<br>
	 */
	public virtual int K3 {
		get {
			return this.ks.Length >= 3 ? this.ks[2] : 0;
		}
	}

	public override bool Equals(object anObject) {
		if ((object)anObject == (object)this) {
			return true;
		}
		if (!(anObject is global::Org.BouncyCastle.Math.EC.F2mFieldElement)) {
			return false;
		}
		global::Org.BouncyCastle.Math.EC.F2mFieldElement b = (global::Org.BouncyCastle.Math.EC.F2mFieldElement)anObject;
		return ((this.m == b.m) && (this.representation == b.representation) && Arrays.AreEqual(this.ks, b.ks) && (this.x.Equals(b.x)));
	}

	public override int GetHashCode() {
		return x.GetHashCode() ^ m ^ Arrays.HashCode(ks);
	}
}
