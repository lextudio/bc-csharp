namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// Immutable element of <c>Fp^6 = Fp^2[v] / (v^3 - (1 + I))</c>, the cubic
/// extension of <see cref="Fp2Element"/> used as the inner level of the BLS12-381
/// pairing field tower.
/// </summary>
/// <remarks>
/// An element is represented as <c>c0 + c1*v + c2*v^2</c> where each c_i is
/// an Fp^2 element. Multiplication uses the relation <c>v^3 = NON_RESIDUE</c>
/// where <c>NON_RESIDUE = 1 + I</c>, the standard BLS12-381 cubic non-residue
/// choice.
/// </remarks>
public sealed partial class Fp6Element {
	/// <summary>The cubic non-residue used to define Fp^6: NON_RESIDUE = 1 + I.</summary>
	internal static readonly Fp2Element NON_RESIDUE;

	/// <summary>
	/// Frobenius2 coefficient for the <c>v</c> basis:
	/// <c>(1 + I)^((p^2 - 1) / 3)</c> in Fp&amp;sup2;. This is a primitive cube
	/// root of unity; together with its square it provides the entire
	/// Frobenius2 action on Fp&amp;sup6;.
	/// </summary>
	private static readonly Fp2Element FROB_SQ_V;

	/// <summary>Square of <c>FROB_SQ_V</c>, applied to the v&amp;sup2; basis component.</summary>
	private static readonly Fp2Element FROB_SQ_V2;

	/// <summary>
	/// Frobenius coefficient for the <c>v</c> basis: <c>(1 + I)^((p - 1) / 3)</c>
	/// in Fp&amp;sup2;.
	/// </summary>
	private static readonly Fp2Element FROB_V;

	/// <summary>Square of <c>FROB_V</c>, applied to the v&amp;sup2; basis component under Frobenius.</summary>
	private static readonly Fp2Element FROB_V2;

	public static readonly Fp6Element Zero;

	public static readonly Fp6Element One;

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
		return new Fp6Element(c0, Fp2Element.Zero, Fp2Element.Zero);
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

	public bool IsZero {
		get {
			return c0.IsZero && c1.IsZero && c2.IsZero;
		}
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

	/// <summary>Multiplication using <c>v^3 = NON_RESIDUE</c>:</summary>
	/// <remarks>
	/// <code>
	///   (a0 + a1*v + a2*v^2) * (b0 + b1*v + b2*v^2)
	///   = (a0*b0 + (a1*b2 + a2*b1)*xi)
	///   + (a0*b1 + a1*b0 + a2*b2*xi) * v
	///   + (a0*b2 + a1*b1 + a2*b0) * v^2
	/// </code>
	/// where xi = NON_RESIDUE. The cross terms come from Karatsuba
	/// (<c>a1*b2 + a2*b1 = (a1 + a2)(b1 + b2) - a1*b1 - a2*b2</c> and so on),
	/// so the product takes six Fp^2 multiplications instead of nine, and the
	/// products by xi need none (see <c>Fp2Element.mulByNonResidue</c>).
	/// </remarks>
	public Fp6Element Mul(Fp6Element other) {
		return Reduce(MulWide(other));
	}

	/// <summary>
	/// <see cref="Fp6Element.Mul"/> without the final reduction: lazy reduction, the six Fp^2
	/// products stay unreduced and are reduced once per output coefficient (6 Fp
	/// reductions instead of 12), or not at all here when the caller sums
	/// further before reducing.
	/// </summary>
	internal Fp2Wide[] MulWide(Fp6Element other) {
		Fp2Wide a0b0 = Fp2Wide.Mul(c0, other.c0);
		Fp2Wide a1b1 = Fp2Wide.Mul(c1, other.c1);
		Fp2Wide a2b2 = Fp2Wide.Mul(c2, other.c2);
		Fp2Wide t1 = Fp2Wide.Mul(c1.Add(c2), other.c1.Add(other.c2)).Sub(a1b1).Sub(a2b2);
		Fp2Wide t2 = Fp2Wide.Mul(c0.Add(c1), other.c0.Add(other.c1)).Sub(a0b0).Sub(a1b1);
		Fp2Wide t3 = Fp2Wide.Mul(c0.Add(c2), other.c0.Add(other.c2)).Sub(a0b0).Sub(a2b2);
		return new Fp2Wide[] { a0b0.Add(t1.MulByNonResidue()), t2.Add(a2b2.MulByNonResidue()), t3.Add(a1b1) };
	}

	/// <summary>Reduces an unreduced Fp^6 value, one reduction per Fp coefficient.</summary>
	internal static Fp6Element Reduce(Fp2Wide[] w) {
		return new Fp6Element(w[0].Reduce(), w[1].Reduce(), w[2].Reduce());
	}

	/// <summary><c>w[0] + w[1]*v + w[2]*v^2</c> times v, unreduced: <c>(xi*w[2], w[0], w[1])</c>.</summary>
	internal static Fp2Wide[] MulByV(Fp2Wide[] w) {
		return new Fp2Wide[] { w[2].MulByNonResidue(), w[0], w[1] };
	}

	internal static Fp2Wide[] Add(Fp2Wide[] a, Fp2Wide[] b) {
		return new Fp2Wide[] { a[0].Add(b[0]), a[1].Add(b[1]), a[2].Add(b[2]) };
	}

	internal static Fp2Wide[] Sub(Fp2Wide[] a, Fp2Wide[] b) {
		return new Fp2Wide[] { a[0].Sub(b[0]), a[1].Sub(b[1]), a[2].Sub(b[2]) };
	}

	/// <summary>
	/// Squaring via the Chung-Hasan SQR3 algorithm: 6 Fp^2 multiplications
	/// versus 9 for the schoolbook product.
	/// </summary>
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

	/// <summary>
	/// Multiplies by the sparse element <c>b0 + b1*v</c>, unreduced: five Fp^2
	/// multiplications instead of six.
	/// </summary>
	/// <remarks>
	/// <code>
	///   c0 = a0*b0 + a2*b1*xi
	///   c1 = (a0 + a1)(b0 + b1) - a0*b0 - a1*b1
	///   c2 = a1*b1 + a2*b0
	/// </code>
	/// </remarks>
	internal Fp2Wide[] MulBy01Wide(Fp2Element b0, Fp2Element b1) {
		Fp2Wide t0 = Fp2Wide.Mul(c0, b0);
		Fp2Wide t1 = Fp2Wide.Mul(c1, b1);
		return new Fp2Wide[] { t0.Add(Fp2Wide.Mul(c2, b1).MulByNonResidue()), Fp2Wide.Mul(c0.Add(c1), b0.Add(b1)).Sub(t0).Sub(t1), t1.Add(Fp2Wide.Mul(c2, b0)) };
	}

	/// <summary>Multiplies by the sparse element <c>b1*v</c>, unreduced: three Fp^2 multiplications.</summary>
	internal Fp2Wide[] MulBy1Wide(Fp2Element b1) {
		return new Fp2Wide[] { Fp2Wide.Mul(c2, b1).MulByNonResidue(), Fp2Wide.Mul(c0, b1), Fp2Wide.Mul(c1, b1) };
	}

	/// <summary>
	/// Multiplies an element of Fp^6 by <c>v</c>, the polynomial generator.
	/// Useful for the Fp^12 multiplication formula.
	/// </summary>
	public Fp6Element MulByV() {
		// (c0 + c1*v + c2*v^2) * v = c0*v + c1*v^2 + c2*v^3
		//                          = c2 * NON_RESIDUE + c0 * v + c1 * v^2
		return new Fp6Element(c2.MulByNonResidue(), c0, c1);
	}

	/// <summary>Multiplies by an Fp^2 scalar.</summary>
	public Fp6Element MulFp2(Fp2Element s) {
		return new Fp6Element(c0.Mul(s), c1.Mul(s), c2.Mul(s));
	}

	/// <summary>Inverse via the standard cubic-extension formula:</summary>
	/// <remarks>
	/// <code>
	///   t0 = c0^2 - xi*c1*c2
	///   t1 = xi*c2^2 - c0*c1
	///   t2 = c1^2 - c0*c2
	///   norm = c0*t0 + xi*c2*t1 + xi*c1*t2
	///   inv = (t0 + t1*v + t2*v^2) / norm
	/// </code>
	/// </remarks>
	public Fp6Element Inverse() {
		if (this.IsZero) {
			throw new System.ArithmeticException("Fp6Element zero is not invertible");
		}
		Fp2Element t0 = c0.Square().Sub(c1.Mul(c2).MulByNonResidue());
		Fp2Element t1 = c2.Square().MulByNonResidue().Sub(c0.Mul(c1));
		Fp2Element t2 = c1.Square().Sub(c0.Mul(c2));
		Fp2Element norm = c0.Mul(t0).Add(c2.Mul(t1).MulByNonResidue()).Add(c1.Mul(t2).MulByNonResidue());
		Fp2Element normInv = norm.Inverse();
		return new Fp6Element(t0.Mul(normInv), t1.Mul(normInv), t2.Mul(normInv));
	}

	/// <summary>
	/// Frobenius&amp;sup2;: raise to the <c>p^2</c> power. Identity on Fp&amp;sup2;
	/// components (Frobenius&amp;sup2; in Fp&amp;sup2; is identity), with the
	/// <c>v</c>-basis components scaled by precomputed Fp&amp;sup2; constants.
	/// </summary>
	public Fp6Element FrobeniusSquared() {
		return new Fp6Element(c0, c1.Mul(FROB_SQ_V), c2.Mul(FROB_SQ_V2));
	}

	/// <summary>
	/// Frobenius: raise to the <c>p</c> power. The Fp&amp;sup2; components are
	/// conjugated (Fp&amp;sup2; Frobenius is conjugation since p &amp;equiv; 3 mod 4),
	/// then the v-basis components are scaled by precomputed coefficients.
	/// </summary>
	public Fp6Element Frobenius() {
		return new Fp6Element(c0.Frobenius(), c1.Frobenius().Mul(FROB_V), c2.Frobenius().Mul(FROB_V2));
	}

	/// <summary>Modular exponentiation by a non-negative integer.</summary>
	public Fp6Element ModPow(BigInteger exponent) {
		if (exponent.Signum() < 0) {
			throw new System.ArgumentException("negative exponent");
		}
		Fp6Element result = One;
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
		Zero = new Fp6Element(Fp2Element.Zero, Fp2Element.Zero, Fp2Element.Zero);
		One = new Fp6Element(Fp2Element.One, Fp2Element.Zero, Fp2Element.Zero);
	}
}
