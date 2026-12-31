namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;

/// <summary>
/// Immutable element of <c>Fp^12 = Fp^6[w] / (w^2 - v)</c>, the outer level
/// of the BLS12-381 pairing field tower.
/// </summary>
/// <remarks>
/// An element is represented as <c>c0 + c1*w</c> where each c_i is an Fp^6
/// element. The relation <c>w^2 = v</c> (the polynomial generator of Fp^6)
/// gives a clean Karatsuba-style multiplication.
/// </remarks>
public sealed partial class Fp12Element {
	public static readonly Fp12Element Zero;

	public static readonly Fp12Element One;

	/// <summary>
	/// Frobenius2 coefficient for the <c>w</c> basis:
	/// <c>(1 + I)^((p^2 - 1) / 6)</c> in Fp&amp;sup2;. Used in
	/// <see cref="Fp12Element.FrobeniusSquared"/>.
	/// </summary>
	private static readonly Fp2Element FROB_SQ_W;

	/// <summary>
	/// Frobenius coefficient for the <c>w</c> basis: <c>(1 + I)^((p - 1) / 6)</c>
	/// in Fp&amp;sup2;.
	/// </summary>
	private static readonly Fp2Element FROB_W;

	private readonly Fp6Element c0;

	private readonly Fp6Element c1;

	private Fp12Element(Fp6Element c0, Fp6Element c1) {
		this.c0 = c0;
		this.c1 = c1;
	}

	public static Fp12Element Of(Fp6Element c0, Fp6Element c1) {
		return new Fp12Element(c0, c1);
	}

	public static Fp12Element FromFp6(Fp6Element c0) {
		return new Fp12Element(c0, Fp6Element.Zero);
	}

	public Fp6Element C0() {
		return c0;
	}

	public Fp6Element C1() {
		return c1;
	}

	public bool IsZero {
		get {
			return c0.IsZero && c1.IsZero;
		}
	}

	public Fp12Element Add(Fp12Element other) {
		return new Fp12Element(c0.Add(other.c0), c1.Add(other.c1));
	}

	public Fp12Element Sub(Fp12Element other) {
		return new Fp12Element(c0.Sub(other.c0), c1.Sub(other.c1));
	}

	public Fp12Element Neg() {
		return new Fp12Element(c0.Neg(), c1.Neg());
	}

	/// <summary>Karatsuba multiplication using <c>w^2 = v</c>:</summary>
	/// <remarks>
	/// <code>
	///   (a0 + a1*w)(b0 + b1*w) = (a0*b0 + a1*b1*v) + ((a0+a1)(b0+b1) - a0*b0 - a1*b1) * w
	/// </code>
	/// </remarks>
	public Fp12Element Mul(Fp12Element other) {
		// Lazy reduction: the three Fp^6 products stay unreduced and the six
		// output Fp^2 coefficients are reduced once each (12 Fp reductions
		// instead of 18).
		Fp2Wide[] a0b0 = c0.MulWide(other.c0);
		Fp2Wide[] a1b1 = c1.MulWide(other.c1);
		Fp2Wide[] t = Fp6Element.Sub(Fp6Element.Sub(c0.Add(c1).MulWide(other.c0.Add(other.c1)), a0b0), a1b1);
		Fp2Wide[] new0 = Fp6Element.Add(a0b0, Fp6Element.MulByV(a1b1));
		return new Fp12Element(Fp6Element.Reduce(new0), Fp6Element.Reduce(t));
	}

	/// <summary>
	/// Multiplies by the sparse element <c>(l0 + l1*v) + (l4*v)*w</c>, the shape
	/// of a Miller-loop line evaluation (its non-zero coefficients sit at
	/// positions 0, 1 and 4 of the Fp^2 basis <c>1, v, v^2, w, vw, v^2w</c>).
	/// Thirteen Fp^2 multiplications instead of eighteen, reduced lazily: one
	/// reduction per output Fp coefficient.
	/// </summary>
	internal Fp12Element MulBy014(Fp2Element l0, Fp2Element l1, Fp2Element l4) {
		Fp2Wide[] t0 = c0.MulBy01Wide(l0, l1);
		Fp2Wide[] t1 = c1.MulBy1Wide(l4);
		Fp2Wide[] t = Fp6Element.Sub(Fp6Element.Sub(c0.Add(c1).MulBy01Wide(l0, l1.Add(l4)), t0), t1);
		return new Fp12Element(Fp6Element.Reduce(Fp6Element.Add(t0, Fp6Element.MulByV(t1))), Fp6Element.Reduce(t));
	}

	/// <summary>
	/// Squaring for elements of the cyclotomic subgroup <c>G_Phi6(p^2)</c>
	/// (where every value of the final exponentiation's hard part lives), by
	/// Granger and Scott, "Faster Squaring in the Cyclotomic Subgroup of Sixth
	/// Degree Extensions" (PKC 2010): viewing the element as three Fp^4 values,
	/// nine Fp^2 squarings instead of the eighteen Fp^2 multiplications of
	/// <see cref="Fp12Element.Square"/>. The result is wrong for elements outside that subgroup.
	/// </summary>
	internal Fp12Element CyclotomicSquare() {
		Fp2Element z0 = c0.C0();
		Fp2Element z4 = c0.C1();
		Fp2Element z3 = c0.C2();
		Fp2Element z2 = c1.C0();
		Fp2Element z1 = c1.C1();
		Fp2Element z5 = c1.C2();
		Fp2Element[] a = Fp4Square(z0, z1);
		Fp2Element[] b = Fp4Square(z2, z3);
		Fp2Element[] c = Fp4Square(z4, z5);
		// z = 3 * t - 2 * z (for the "real" halves) or 3 * t + 2 * z (for the "imaginary" halves).
		z0 = TriplePlusTwice(a[0], z0.Neg());
		z1 = TriplePlusTwice(a[1], z1);
		z4 = TriplePlusTwice(b[0], z4.Neg());
		z5 = TriplePlusTwice(b[1], z5);
		z2 = TriplePlusTwice(c[1].MulByNonResidue(), z2);
		z3 = TriplePlusTwice(c[0], z3.Neg());
		return new Fp12Element(Fp6Element.Of(z0, z4, z3), Fp6Element.Of(z2, z1, z5));
	}

	/// <summary><c>3t + 2z</c>.</summary>
	private static Fp2Element TriplePlusTwice(Fp2Element t, Fp2Element z) {
		Fp2Element s = t.Add(z);
		return s.Add(s).Add(t);
	}

	/// <summary>
	/// Squares <c>a + b*s</c> in <c>Fp^4 = Fp^2[s] / (s^2 - xi)</c>, xi = 1 + I:
	/// <c>(a^2 + xi*b^2) + ((a + b)^2 - a^2 - b^2) * s</c>, three Fp^2 squarings.
	/// </summary>
	private static Fp2Element[] Fp4Square(Fp2Element a, Fp2Element b) {
		Fp2Wide t0 = Fp2Wide.Square(a);
		Fp2Wide t1 = Fp2Wide.Square(b);
		Fp2Element c0 = t1.MulByNonResidue().Add(t0).Reduce();
		Fp2Element c1 = Fp2Wide.Square(a.Add(b)).Sub(t0).Sub(t1).Reduce();
		return new Fp2Element[] { c0, c1 };
	}

	/// <summary>
	/// <c>this^e</c> for <c>this</c> in the cyclotomic subgroup and
	/// <c>e &gt;= 0</c>, left to right with <c>cyclotomicSquare()</c> over the
	/// width-4 NAF of <c>e</c>: its digits are 0 or odd in <c>[-7, 7]</c>,
	/// with at most one non-zero digit in any four consecutive ones. A
	/// negative digit multiplies by the conjugate of the precomputed odd power,
	/// which in the cyclotomic subgroup is its inverse. For the hard part's
	/// 63-bit <c>(|x| + 1) / 3</c> (28 set bits, the alternating pattern of
	/// <c>0x5555</c> that a plain NAF cannot thin) this takes 16 Fp^12
	/// multiplications, precomputation included, instead of 27.
	/// </summary>
	internal Fp12Element CyclotomicPow(BigInteger e) {
		byte[] digits = WNafUtilities.GenerateWindowNaf(4, e);
		if (digits.Length == 0) {
			return One;
		}
		int maxDigit = 0;
		for (int i = 0; i < digits.Length; ++i) {
			maxDigit = JavaMath.Max(maxDigit, JavaMath.Abs((sbyte)digits[i]));
		}
		// odd[j] = this^(2j + 1), as far as the digits need.
		Fp12Element[] odd = new Fp12Element[(maxDigit + 1) / 2];
		odd[0] = this;
		if (odd.Length > 1) {
			Fp12Element square = CyclotomicSquare();
			for (int j = 1; j < odd.Length; ++j) {
				odd[j] = odd[j - 1].Mul(square);
			}
		}
		// The most significant digit of a positive integer's NAF is positive.
		int top = digits.Length - 1;
		Fp12Element result = odd[(sbyte)digits[top] >> 1];
		for (int i = top - 1; i >= 0; --i) {
			result = result.CyclotomicSquare();
			int d = (sbyte)digits[i];
			if (d > 0) {
				result = result.Mul(odd[d >> 1]);
			}
			else if (d < 0) {
				result = result.Mul(odd[-d >> 1].Conjugate());
			}
		}
		return result;
	}

	/// <summary>
	/// <c>this^e</c> for <c>this</c> in the cyclotomic subgroup and
	/// <c>e &gt;= 0</c>, by Karabina's compressed squaring ("Squaring in
	/// cyclotomic subgroups", Math. Comp. 82, 2013; formulas as in Aranha,
	/// Karabina, Longa, Gebotys and L&amp;oacute;pez, "Faster explicit formulas for
	/// computing pairings over ordinary curves", Eurocrypt 2011, sec. 5.2).
	/// </summary>
	/// <remarks>
	/// <para>
	/// An element of the subgroup is determined by four of its six Fp^2
	/// coefficients, <c>g2, g3, g4, g5</c> in the numbering of
	/// <c>cyclotomicSquare()</c>, and those four square among themselves in
	/// six Fp^2 squarings instead of nine. This squares the compressed form
	/// <c>bitLength(e) - 1</c> times, keeps <c>this^(2^i)</c> for each set
	/// bit i of e, decompresses them together (one Fp^2 inversion for all of
	/// them, by Montgomery's trick) and multiplies them. Decompression costs
	/// about as much as a few squarings, so this pays for sparse exponents
	/// such as |x| (six set bits in 64), not dense ones.
	/// </para><para>
	/// Decompression divides by <c>g2</c>; if any kept power has
	/// <c>g2 = 0</c> (the identity does, any other element with probability
	/// about <c>p^-2</c>) this falls back to <c>cyclotomicPow</c>.</para>
	/// </remarks>
	internal Fp12Element CyclotomicPowCompressed(BigInteger e) {
		int n = e.BitCount();
		Fp2Element[][] kept = new Fp2Element[n][];
		Fp2Element[] g = new Fp2Element[] { c1.C0(), c0.C2(), c0.C1(), c1.C2() };
		int k = 0;
		for (int i = 0; i < e.BitLength(); ++i) {
			if (i > 0) {
				g = CompressedSquare(g);
			}
			if (e.TestBit(i)) {
				kept[k++] = g;
			}
		}
		// Batch inversion of the denominators 4 * g2 (Montgomery's trick).
		Fp2Element[] prefix = new Fp2Element[n];
		Fp2Element acc = Fp2Element.One;
		for (int j = 0; j < n; ++j) {
			Fp2Element g2 = kept[j][0];
			if (g2.IsZero) {
				return CyclotomicPow(e);
			}
			Fp2Element d = g2.Add(g2);
			acc = acc.Mul(d.Add(d));
			prefix[j] = acc;
		}
		Fp2Element inv = acc.Inverse();
		Fp12Element result = One;
		for (int j = n - 1; j >= 0; --j) {
			Fp2Element g2 = kept[j][0];
			Fp2Element dInv = j == 0 ? inv : inv.Mul(prefix[j - 1]);
			if (j > 0) {
				Fp2Element d = g2.Add(g2);
				inv = inv.Mul(d.Add(d));
			}
			Fp12Element power = Decompress(kept[j], dInv);
			result = j == n - 1 ? power : result.Mul(power);
		}
		return result;
	}

	/// <summary>Karabina's squaring of a compressed element <c>[g2, g3, g4, g5]</c>:</summary>
	/// <remarks>
	/// <code>
	///   h2 = 2 g2 + 3 xi (2 g4 g5)        h3 = 3 (g4^2 + xi g5^2) - 2 g3
	///   h4 = 3 (g2^2 + xi g3^2) - 2 g4    h5 = 2 g5 + 3 (2 g2 g3)
	/// </code>
	/// with <c>2 gi gj = (gi + gj)^2 - gi^2 - gj^2</c>: six Fp^2 squarings,
	/// reduced once per output coefficient.
	/// </remarks>
	private static Fp2Element[] CompressedSquare(Fp2Element[] g) {
		Fp2Element g2 = g[0];
		Fp2Element g3 = g[1];
		Fp2Element g4 = g[2];
		Fp2Element g5 = g[3];
		Fp2Wide s2 = Fp2Wide.Square(g2);
		Fp2Wide s3 = Fp2Wide.Square(g3);
		Fp2Wide s4 = Fp2Wide.Square(g4);
		Fp2Wide s5 = Fp2Wide.Square(g5);
		Fp2Element t45 = s5.MulByNonResidue().Add(s4).Reduce();
		Fp2Element t23 = s3.MulByNonResidue().Add(s2).Reduce();
		Fp2Element m45 = Fp2Wide.Square(g4.Add(g5)).Sub(s4).Sub(s5).Reduce();
		Fp2Element m23 = Fp2Wide.Square(g2.Add(g3)).Sub(s2).Sub(s3).Reduce();
		return new Fp2Element[] { TriplePlusTwice(m45.MulByNonResidue(), g2), TriplePlusTwice(t45, g3.Neg()), TriplePlusTwice(t23, g4.Neg()), TriplePlusTwice(m23, g5) };
	}

	/// <summary>
	/// Recovers the full element from <c>[g2, g3, g4, g5]</c> given
	/// <c>dInv = (4 g2)^-1</c>:
	/// </summary>
	/// <remarks>
	/// <code>
	///   g1 = (xi g5^2 + 3 g4^2 - 2 g3) / (4 g2)
	///   g0 = xi (2 g1^2 + g2 g5 - 3 g3 g4) + 1
	/// </code>
	/// </remarks>
	private static Fp12Element Decompress(Fp2Element[] g, Fp2Element dInv) {
		Fp2Element g2 = g[0];
		Fp2Element g3 = g[1];
		Fp2Element g4 = g[2];
		Fp2Element g5 = g[3];
		Fp2Wide s4 = Fp2Wide.Square(g4);
		Fp2Wide num = s4.Add(s4).Add(s4).Add(Fp2Wide.Square(g5).MulByNonResidue());
		Fp2Element g1 = num.Reduce().Sub(g3.Add(g3)).Mul(dInv);
		Fp2Wide s1 = Fp2Wide.Square(g1);
		Fp2Wide p34 = Fp2Wide.Mul(g3, g4);
		Fp2Element g0 = s1.Add(s1).Add(Fp2Wide.Mul(g2, g5)).Sub(p34.Add(p34).Add(p34)).MulByNonResidue().Reduce().Add(Fp2Element.One);
		return new Fp12Element(Fp6Element.Of(g0, g4, g3), Fp6Element.Of(g2, g1, g5));
	}

	/// <summary>
	/// Squaring via complex-style: (a0 + a1*w)^2 = (a0+a1)(a0+a1*v) - a0*a1 - a0*a1*v + 2*a0*a1*w.
	/// Three Fp^6 multiplications versus four for the Karatsuba product.
	/// </summary>
	public Fp12Element Square() {
		Fp6Element ab = c0.Mul(c1);
		Fp6Element c0PlusC1 = c0.Add(c1);
		Fp6Element c0PlusVc1 = c0.Add(c1.MulByV());
		Fp6Element new0 = c0PlusC1.Mul(c0PlusVc1).Sub(ab).Sub(ab.MulByV());
		Fp6Element new1 = ab.Add(ab);
		return new Fp12Element(new0, new1);
	}

	/// <summary>
	/// Frobenius&amp;sup2;: raise to the <c>p^2</c> power. Combines
	/// <see cref="Fp6Element.FrobeniusSquared"/> on each Fp&amp;sup6; component
	/// with a multiplication by the precomputed Fp&amp;sup2; coefficient
	/// for the <c>w</c> basis on the c1 component.
	/// </summary>
	public Fp12Element FrobeniusSquared() {
		return new Fp12Element(c0.FrobeniusSquared(), c1.FrobeniusSquared().MulFp2(FROB_SQ_W));
	}

	/// <summary>
	/// Frobenius: raise to the <c>p</c> power. Combines
	/// <see cref="Fp6Element.Frobenius"/> on each Fp&amp;sup6; component with a
	/// multiplication by the precomputed Fp&amp;sup2; coefficient for the
	/// <c>w</c> basis on the c1 component.
	/// </summary>
	public Fp12Element Frobenius() {
		return new Fp12Element(c0.Frobenius(), c1.Frobenius().MulFp2(FROB_W));
	}

	/// <summary>
	/// Conjugate: (c0 + c1*w) → (c0 - c1*w). For BLS12-381 this equals the
	/// Fp^12 Frobenius applied 6 times (i.e. raising to the p^6 power), since
	/// the cyclotomic structure makes p^6-Frobenius act as conjugation.
	/// </summary>
	public Fp12Element Conjugate() {
		return new Fp12Element(c0, c1.Neg());
	}

	/// <summary>Modular inverse:</summary>
	/// <remarks>
	/// <code>
	///   (c0 + c1*w)^-1 = (c0 - c1*w) / (c0^2 - c1^2 * v)
	/// </code>
	/// </remarks>
	public Fp12Element Inverse() {
		if (this.IsZero) {
			throw new System.ArithmeticException("Fp12Element zero is not invertible");
		}
		Fp6Element norm = c0.Square().Sub(c1.Square().MulByV());
		Fp6Element normInv = norm.Inverse();
		return new Fp12Element(c0.Mul(normInv), c1.Neg().Mul(normInv));
	}

	/// <summary>
	/// Modular exponentiation by an integer exponent. Uses right-to-left
	/// square-and-multiply on the bit representation of <c>exponent</c>;
	/// a negative exponent is handled by inverting and recursing on the
	/// absolute value.
	/// </summary>
	public Fp12Element ModPow(BigInteger exponent) {
		if (exponent.Signum() < 0) {
			return Inverse().ModPow(exponent.Negate());
		}
		Fp12Element result = One;
		Fp12Element @base = this;
		for (int i = 0; i < exponent.BitLength(); ++i) {
			if (exponent.TestBit(i)) {
				result = result.Mul(@base);
			}
			@base = @base.Square();
		}
		return result;
	}

	public override bool Equals(object other) {
		if (!(other is Fp12Element)) {
			return false;
		}
		Fp12Element o = (Fp12Element)other;
		return c0.Equals(o.c0) && c1.Equals(o.c1);
	}

	public override int GetHashCode() {
		return c0.GetHashCode() * 31 + c1.GetHashCode();
	}

	public override string ToString() {
		return "Fp12{" + c0 + ", " + c1 + "}";
	}

	static Fp12Element() {
		Zero = new Fp12Element(Fp6Element.Zero, Fp6Element.Zero);
		One = new Fp12Element(Fp6Element.One, Fp6Element.Zero);
		{
			BigInteger pSqMinus1Over6 = Fp2Element.P.Pow(2).Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(6));
			FROB_SQ_W = Fp6Element.NON_RESIDUE.ModPow(pSqMinus1Over6);
			BigInteger pMinus1Over6 = Fp2Element.P.Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(6));
			FROB_W = Fp6Element.NON_RESIDUE.ModPow(pMinus1Over6);
		}
	}
}
