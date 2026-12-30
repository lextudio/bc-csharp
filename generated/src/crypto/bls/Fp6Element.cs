namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * Immutable element of {@code Fp^6 = Fp^2[v] / (v^3 - (1 + I))}, the cubic
 * extension of {@link Fp2Element} used as the inner level of the BLS12-381
 * pairing field tower.
 * <p>
 * An element is represented as {@code c0 + c1*v + c2*v^2} where each c_i is
 * an Fp^2 element. Multiplication uses the relation {@code v^3 = NON_RESIDUE}
 * where {@code NON_RESIDUE = 1 + I}, the standard BLS12-381 cubic non-residue
 * choice.
 */
public sealed partial class Fp6Element {
	/* The cubic non-residue used to define Fp^6: NON_RESIDUE = 1 + I. */
	internal static readonly Fp2Element NON_RESIDUE;

	/*
	 * Frobenius<sup>2</sup> coefficient for the {@code v} basis:
	 * {@code (1 + I)^((p^2 - 1) / 3)} in Fp&sup2;. This is a primitive cube
	 * root of unity; together with its square it provides the entire
	 * Frobenius<sup>2</sup> action on Fp&sup6;.
	 */
	private static readonly Fp2Element FROB_SQ_V;

	/* Square of {@link #FROB_SQ_V}, applied to the v&sup2; basis component. */
	private static readonly Fp2Element FROB_SQ_V2;

	/*
	 * Frobenius coefficient for the {@code v} basis: {@code (1 + I)^((p - 1) / 3)}
	 * in Fp&sup2;.
	 */
	private static readonly Fp2Element FROB_V;

	/* Square of {@link #FROB_V}, applied to the v&sup2; basis component under Frobenius. */
	private static readonly Fp2Element FROB_V2;

	public static readonly Fp6Element ZERO;

	public static readonly Fp6Element ONE;

	private readonly Fp2Element c0;

	private readonly Fp2Element c1;

	private readonly Fp2Element c2;

	private Fp6Element(Fp2Element c0, Fp2Element c1, Fp2Element c2) {
		this.c0 = c0;
		this.c1 = c1;
		this.c2 = c2;
	}

	public static Fp6Element Of(Fp2Element c0, Fp2Element c1, Fp2Element c2) {
		return new Fp6Element(c0, c1, c2);
	}

	public static Fp6Element FromFp2(Fp2Element c0) {
		return new Fp6Element(c0, Fp2Element.ZERO, Fp2Element.ZERO);
	}

	public Fp2Element C0() {
		return c0;
	}

	public Fp2Element C1() {
		return c1;
	}

	public Fp2Element C2() {
		return c2;
	}

	public bool IsZero() {
		return c0.IsZero() && c1.IsZero() && c2.IsZero();
	}

	public Fp6Element Add(Fp6Element other) {
		return new Fp6Element(c0.Add(other.c0), c1.Add(other.c1), c2.Add(other.c2));
	}

	public Fp6Element Sub(Fp6Element other) {
		return new Fp6Element(c0.Sub(other.c0), c1.Sub(other.c1), c2.Sub(other.c2));
	}

	public Fp6Element Neg() {
		return new Fp6Element(c0.Neg(), c1.Neg(), c2.Neg());
	}

	/*
	 * Multiplication using {@code v^3 = NON_RESIDUE}:
	 * <pre>
	 *   (a0 + a1*v + a2*v^2) * (b0 + b1*v + b2*v^2)
	 *   = (a0*b0 + (a1*b2 + a2*b1)*xi)
	 *   + (a0*b1 + a1*b0 + a2*b2*xi) * v
	 *   + (a0*b2 + a1*b1 + a2*b0) * v^2
	 * </pre>
	 * where xi = NON_RESIDUE. The cross terms come from Karatsuba
	 * ({@code a1*b2 + a2*b1 = (a1 + a2)(b1 + b2) - a1*b1 - a2*b2} and so on),
	 * so the product takes six Fp^2 multiplications instead of nine, and the
	 * products by xi need none (see {@link Fp2Element#mulByNonResidue}).
	 */
	public Fp6Element Mul(Fp6Element other) {
		return Reduce(MulWide(other));
	}

	/*
	 * {@link #mul} without the final reduction: lazy reduction, the six Fp^2
	 * products stay unreduced and are reduced once per output coefficient (6 Fp
	 * reductions instead of 12), or not at all here when the caller sums
	 * further before reducing.
	 */
	internal Fp2Wide[] MulWide(Fp6Element other) {
		Fp2Wide a0b0 = Fp2Wide.Mul(c0, other.c0);
		Fp2Wide a1b1 = Fp2Wide.Mul(c1, other.c1);
		Fp2Wide a2b2 = Fp2Wide.Mul(c2, other.c2);
		Fp2Wide t1 = Fp2Wide.Mul(c1.Add(c2), other.c1.Add(other.c2)).Sub(a1b1).Sub(a2b2);
		Fp2Wide t2 = Fp2Wide.Mul(c0.Add(c1), other.c0.Add(other.c1)).Sub(a0b0).Sub(a1b1);
		Fp2Wide t3 = Fp2Wide.Mul(c0.Add(c2), other.c0.Add(other.c2)).Sub(a0b0).Sub(a2b2);
		return new Fp2Wide[] { a0b0.Add(t1.MulByNonResidue()), t2.Add(a2b2.MulByNonResidue()), t3.Add(a1b1) };
	}

	/* Reduces an unreduced Fp^6 value, one reduction per Fp coefficient. */
	internal static Fp6Element Reduce(Fp2Wide[] w) {
		return new Fp6Element(w[0].Reduce(), w[1].Reduce(), w[2].Reduce());
	}

	/* {@code w[0] + w[1]*v + w[2]*v^2} times v, unreduced: {@code (xi*w[2], w[0], w[1])}. */
	internal static Fp2Wide[] MulByV(Fp2Wide[] w) {
		return new Fp2Wide[] { w[2].MulByNonResidue(), w[0], w[1] };
	}

	internal static Fp2Wide[] Add(Fp2Wide[] a, Fp2Wide[] b) {
		return new Fp2Wide[] { a[0].Add(b[0]), a[1].Add(b[1]), a[2].Add(b[2]) };
	}

	internal static Fp2Wide[] Sub(Fp2Wide[] a, Fp2Wide[] b) {
		return new Fp2Wide[] { a[0].Sub(b[0]), a[1].Sub(b[1]), a[2].Sub(b[2]) };
	}

	/*
	 * Squaring via the Chung-Hasan SQR3 algorithm: 6 Fp^2 multiplications
	 * versus 9 for the schoolbook product.
	 */
	public Fp6Element Square() {
		Fp2Element s0 = c0.Square();
		Fp2Element ab = c0.Mul(c1);
		Fp2Element s1 = ab.Add(ab);
		Fp2Element s2 = c0.Sub(c1).Add(c2).Square();
		Fp2Element bc = c1.Mul(c2);
		Fp2Element s3 = bc.Add(bc);
		Fp2Element s4 = c2.Square();
		Fp2Element new0 = s0.Add(s3.MulByNonResidue());
		Fp2Element new1 = s1.Add(s4.MulByNonResidue());
		Fp2Element new2 = s1.Add(s2).Add(s3).Sub(s0).Sub(s4);
		return new Fp6Element(new0, new1, new2);
	}

	/*
	 * Multiplies by the sparse element {@code b0 + b1*v}, unreduced: five Fp^2
	 * multiplications instead of six.
	 * <pre>
	 *   c0 = a0*b0 + a2*b1*xi
	 *   c1 = (a0 + a1)(b0 + b1) - a0*b0 - a1*b1
	 *   c2 = a1*b1 + a2*b0
	 * </pre>
	 */
	internal Fp2Wide[] MulBy01Wide(Fp2Element b0, Fp2Element b1) {
		Fp2Wide t0 = Fp2Wide.Mul(c0, b0);
		Fp2Wide t1 = Fp2Wide.Mul(c1, b1);
		return new Fp2Wide[] { t0.Add(Fp2Wide.Mul(c2, b1).MulByNonResidue()), Fp2Wide.Mul(c0.Add(c1), b0.Add(b1)).Sub(t0).Sub(t1), t1.Add(Fp2Wide.Mul(c2, b0)) };
	}

	/*
	 * Multiplies by the sparse element {@code b1*v}, unreduced: three Fp^2 multiplications.
	 */
	internal Fp2Wide[] MulBy1Wide(Fp2Element b1) {
		return new Fp2Wide[] { Fp2Wide.Mul(c2, b1).MulByNonResidue(), Fp2Wide.Mul(c0, b1), Fp2Wide.Mul(c1, b1) };
	}

	/*
	 * Multiplies an element of Fp^6 by {@code v}, the polynomial generator.
	 * Useful for the Fp^12 multiplication formula.
	 */
	public Fp6Element MulByV() {
		// (c0 + c1*v + c2*v^2) * v = c0*v + c1*v^2 + c2*v^3
		//                          = c2 * NON_RESIDUE + c0 * v + c1 * v^2
		return new Fp6Element(c2.MulByNonResidue(), c0, c1);
	}

	/*
	 * Multiplies by an Fp^2 scalar.
	 */
	public Fp6Element MulFp2(Fp2Element s) {
		return new Fp6Element(c0.Mul(s), c1.Mul(s), c2.Mul(s));
	}

	/*
	 * Inverse via the standard cubic-extension formula:
	 * <pre>
	 *   t0 = c0^2 - xi*c1*c2
	 *   t1 = xi*c2^2 - c0*c1
	 *   t2 = c1^2 - c0*c2
	 *   norm = c0*t0 + xi*c2*t1 + xi*c1*t2
	 *   inv = (t0 + t1*v + t2*v^2) / norm
	 * </pre>
	 */
	public Fp6Element Inverse() {
		if (IsZero()) {
			throw new System.ArithmeticException("Fp6Element zero is not invertible");
		}
		Fp2Element t0 = c0.Square().Sub(c1.Mul(c2).MulByNonResidue());
		Fp2Element t1 = c2.Square().MulByNonResidue().Sub(c0.Mul(c1));
		Fp2Element t2 = c1.Square().Sub(c0.Mul(c2));
		Fp2Element norm = c0.Mul(t0).Add(c2.Mul(t1).MulByNonResidue()).Add(c1.Mul(t2).MulByNonResidue());
		Fp2Element normInv = norm.Inverse();
		return new Fp6Element(t0.Mul(normInv), t1.Mul(normInv), t2.Mul(normInv));
	}

	/*
	 * Frobenius&sup2;: raise to the {@code p^2} power. Identity on Fp&sup2;
	 * components (Frobenius&sup2; in Fp&sup2; is identity), with the
	 * {@code v}-basis components scaled by precomputed Fp&sup2; constants.
	 */
	public Fp6Element FrobeniusSquared() {
		return new Fp6Element(c0, c1.Mul(FROB_SQ_V), c2.Mul(FROB_SQ_V2));
	}

	/*
	 * Frobenius: raise to the {@code p} power. The Fp&sup2; components are
	 * conjugated (Fp&sup2; Frobenius is conjugation since p &equiv; 3 mod 4),
	 * then the v-basis components are scaled by precomputed coefficients.
	 */
	public Fp6Element Frobenius() {
		return new Fp6Element(c0.Frobenius(), c1.Frobenius().Mul(FROB_V), c2.Frobenius().Mul(FROB_V2));
	}

	/*
	 * Modular exponentiation by a non-negative integer.
	 */
	public Fp6Element ModPow(BigInteger exponent) {
		if (exponent.Signum() < 0) {
			throw new System.ArgumentException("negative exponent");
		}
		Fp6Element result = ONE;
		Fp6Element @base = this;
		for (int i = 0; i < exponent.BitLength(); ++i) {
			if (exponent.TestBit(i)) {
				result = result.Mul(@base);
			}
			@base = @base.Square();
		}
		return result;
	}

	public override bool Equals(object other) {
		if (!(other is Fp6Element)) {
			return false;
		}
		Fp6Element o = (Fp6Element)other;
		return c0.Equals(o.c0) && c1.Equals(o.c1) && c2.Equals(o.c2);
	}

	public override int GetHashCode() {
		return (c0.GetHashCode() * 31 + c1.GetHashCode()) * 31 + c2.GetHashCode();
	}

	public override string ToString() {
		return "Fp6{" + c0 + ", " + c1 + ", " + c2 + "}";
	}

	static Fp6Element() {
		NON_RESIDUE = Fp2Element.Of(1, 1);
		{
			BigInteger pSqMinus1Over3 = Fp2Element.P.Pow(2).Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(3));
			FROB_SQ_V = NON_RESIDUE.ModPow(pSqMinus1Over3);
			FROB_SQ_V2 = FROB_SQ_V.Square();
			BigInteger pMinus1Over3 = Fp2Element.P.Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(3));
			FROB_V = NON_RESIDUE.ModPow(pMinus1Over3);
			FROB_V2 = FROB_V.Square();
		}
		ZERO = new Fp6Element(Fp2Element.ZERO, Fp2Element.ZERO, Fp2Element.ZERO);
		ONE = new Fp6Element(Fp2Element.ONE, Fp2Element.ZERO, Fp2Element.ZERO);
	}
}
