namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Optimal ate pairing on BLS12-381: a bilinear, non-degenerate map
/// <c>e: G1 x G2 -&gt; GT</c> where GT is the order-r subgroup of Fp^12 ^*.
/// </summary>
/// <remarks>
/// <list type="bullet">
///   <item><description>The Miller loop keeps <c>T</c> on the twist <c>E'(Fp^2)</c> in
///       homogeneous projective coordinates, so no step inverts, and
///       evaluates each line at <c>P</c> directly as a sparse Fp^12 element
///       with three non-zero Fp^2 coefficients, multiplied into the accumulator by
///       <c>Fp12Element.mulBy014</c>. The lines are scaled by Fp^2 and Fp^4
///       factors (the twist's <c>w^3</c> and the projective denominators); every
///       such factor lies in a proper subfield of Fp^12, which the final
///       exponentiation maps to 1, so the pairing value is unchanged.</description></item>
///   <item><description>The final exponentiation splits into the Frobenius-based easy part and
///       the hard part described at <c>finalExponentiation</c>.</description></item>
/// </list>
/// </remarks>
public partial class Bls12_381Pairing {
	/// <summary>BLS12-381 trace parameter |x|: 0xd201000000010000. The actual x is negative.</summary>
	private static readonly BigInteger ABS_X;

	/// <summary>
	/// Hard-part exponent <c>(p^4 - p^2 + 1) / r</c> (~1269 bits), applied
	/// after the Frobenius-based easy part. The full final exponent
	/// <c>(p^12 - 1) / r</c> (~4317 bits) factors as
	/// <c>(p^6 - 1) * (p^2 + 1) * (p^4 - p^2 + 1) / r</c>; the easy part
	/// computes <c>f^((p^6 - 1)(p^2 + 1))</c> essentially for free using
	/// conjugation and one Frobenius&amp;sup2; application, leaving only this
	/// shorter exponent, which <see cref="Bls12_381Pairing.HardPart"/> applies by an addition chain
	/// in x (kept for the tests that check that chain against a direct power).
	/// </summary>
	public static readonly BigInteger HardExponent;

	/// <summary>BLS12-381 trace parameter x = -<c>ABS_X</c>.</summary>
	private static readonly BigInteger X;

	/// <summary>
	/// <c>(1 - x) / 3 = (|x| + 1) / 3</c>, 63 bits: the cube-factor-free hard
	/// part raises to <c>(x - 1)^2 / 3 = ((1 - x) / 3) * (|x| + 1)</c>. The
	/// division is exact for the BLS12 family by construction.
	/// </summary>
	private static readonly BigInteger ONE_MINUS_X_OVER_3;

	private Bls12_381Pairing() {
	}

	/// <summary>
	/// Compute the optimal ate pairing <c>e(P, Q)</c> for <c>P</c> on
	/// BLS12-381 G1 and <c>Q</c> on BLS12-381 G2.
	/// </summary>
	/// <param name="g1">
	/// a point on the BLS12-381 G1 curve. Must be in the
	///           prime-order subgroup; this method does not subgroup-check.
	/// </param>
	/// <param name="g2">
	/// a point on the BLS12-381 G2 curve. Must be in the
	///           prime-order subgroup; this method does not subgroup-check.
	/// </param>
	/// <returns>
	/// <c>e(P, Q)</c> as an Fp^12 element in the order-r subgroup of
	///         Fp^12 ^*. Returns 1 if either input is the point at infinity.
	/// </returns>
	public static Fp12Element Pair(ECPoint g1, Bls12_381G2Point g2) {
		return MultiPair(new ECPoint[] { g1 }, new Bls12_381G2Point[] { g2 });
	}

	/// <summary>
	/// Multi-pairing: compute the product
	/// <c>e(P_0, Q_0) * e(P_1, Q_1) * ... * e(P_{n-1}, Q_{n-1})</c> with a
	/// single shared Miller loop and a single final exponentiation. This
	/// cuts a 2-pairing verification (e.g. BLS signature verify) to
	/// roughly the cost of one pair() call, since the dominant final
	/// exponentiation is performed only once.
	/// </summary>
	/// <param name="g1Points">G1 inputs.</param>
	/// <param name="g2Points">G2 inputs; must be the same length as <c>g1Points</c>.</param>
	/// <returns>the product of pairings as an element of GT.</returns>
	/// <remarks>
	/// <para>
	/// Pairs whose G1 or G2 component is the point at infinity are skipped
	/// (their pairing value is 1, identity in GT). If all pairs are skipped,
	/// the result is <see cref="Fp12Element.One"/>.</para><para>Throws <c>IllegalArgumentException</c> if the arrays differ in length.</para>
	/// </remarks>
	public static Fp12Element MultiPair(ECPoint[] g1Points, Bls12_381G2Point[] g2Points) {
		if (g1Points.Length != g2Points.Length) {
			throw new System.ArgumentException("g1 / g2 arrays must be the same length");
		}
		// Skip pairs with a point at infinity: their pairing value is 1.
		int n = 0;
		for (int i = 0; i < g1Points.Length; ++i) {
			if (!g1Points[i].IsInfinity && !g2Points[i].IsInfinity) {
				n++;
			}
		}
		if (n == 0) {
			return Fp12Element.One;
		}
		int[][] negXP = Arrays.New<int>(n, Fp.SIZE);
		int[][] yP = Arrays.New<int>(n, Fp.SIZE);
		Fp2Element[] xQ = new Fp2Element[n];
		Fp2Element[] yQ = new Fp2Element[n];
		Fp2Element[][] t = new Fp2Element[n][];
		int k = 0;
		for (int i = 0; i < g1Points.Length; ++i) {
			if (g1Points[i].IsInfinity || g2Points[i].IsInfinity) {
				continue;
			}
			ECPoint normalised = g1Points[i].Normalize();
			Fp.FromBigInteger(normalised.AffineXCoord.ToBigInteger().Negate(), negXP[k], 0);
			Fp.FromBigInteger(normalised.AffineYCoord.ToBigInteger(), yP[k], 0);
			xQ[k] = g2Points[i].X();
			yQ[k] = g2Points[i].Y();
			t[k] = new Fp2Element[] { xQ[k], yQ[k], Fp2Element.One };
			k++;
		}
		Fp12Element f = Fp12Element.One;
		int hiBit = ABS_X.BitLength() - 1;
		for (int i = hiBit - 1; i >= 0; --i) {
			f = f.Square();
			for (int j = 0; j < n; ++j) {
				f = DoublingStep(f, t[j], negXP[j], yP[j]);
			}
			if (ABS_X.TestBit(i)) {
				for (int j = 0; j < n; ++j) {
					f = AdditionStep(f, t[j], xQ[j], yQ[j], negXP[j], yP[j]);
				}
			}
		}
		return FinalExponentiation(f.Conjugate());
	}

	/// <summary>
	/// Frobenius-based final exponentiation in two stages, producing exactly
	/// <c>f^((p^12 - 1) / r)</c> — the canonical pairing value, with no
	/// cube factor.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Easy part <c>f^((p^6 - 1)(p^2 + 1))</c>: computed as
	/// <c>conjugate(f) * inverse(f)</c> (one Fp&amp;sup12; inverse) followed by
	/// <c>result * frobeniusSquared(result)</c> (one Frobenius&amp;sup2; +
	/// one mul). After the easy part, the result lives in the cyclotomic
	/// subgroup of Fp&amp;sup12;, where <c>conjugate</c> equals inversion.
	/// </para><para>
	/// Hard part <c>easy^((p^4 - p^2 + 1) / r)</c> via the
	/// Hayashida-Hayasaka-Teruya 2020 decomposition for the BLS12 family
	/// with k = 12, rearranged to factor out the +3 term that would
	/// otherwise leave a cube factor:
	/// <code>
	///   3 * Phi_12(p) / r = (x - 1)^2 * (x + p) * (x^2 + p^2 - 1) + 3
	///   =&gt;  hard          = [(x - 1)^2 / 3] * (x + p) * (x^2 + p^2 - 1) + 1
	/// </code>
	/// For the BLS12 family, <c>(x - 1)^2</c> is divisible by 3 by
	/// construction (the curve parameterisation requires it for
	/// <c>p(x)</c> to have integer coefficients), so the <c>/3</c>
	/// collapses into a precomputable ~126-bit integer, applied as a power
	/// by <c>ONE_MINUS_X_OVER_3</c> followed by one by <c>|x| + 1</c>.
	/// The remaining structure is the same as before, but the final
	/// <c>+3</c> becomes <c>+1</c>, so we multiply by <c>f</c> rather
	/// than <c>f^3</c>. Net cost is slightly higher than the cube-factored
	/// variant (a ~126-bit power replaces three exp-by-|x| ops + a square)
	/// but produces a pairing value byte-comparable against any other
	/// BLS12-381 implementation (blst, mcl, zkcrypto, …).</para>
	/// </remarks>
	private static Fp12Element FinalExponentiation(Fp12Element f) {
		Fp12Element f1 = f.Conjugate().Mul(f.Inverse());
		// f^(p^6 - 1)
		Fp12Element easy = f1.FrobeniusSquared().Mul(f1);
		// f^((p^6 - 1)(p^2 + 1))
		return HardPart(easy);
	}

	/// <summary>
	/// The hard part of the final exponentiation, exposed for cross-package
	/// layered testing (the test classes live in
	/// <c>org.bouncycastle.crypto.hash2curve.test</c> and need direct access
	/// to the easy/hard split for KAT comparison against reference outputs).
	/// Not part of the intended public API of this class — production callers
	/// should use <see cref="Bls12_381Pairing.Pair"/> / <see cref="Bls12_381Pairing.MultiPair"/>.
	/// </summary>
	/// <remarks>
	/// <c>f</c> must lie in the cyclotomic subgroup, as the output of the easy
	/// part does: every power here squares with the Granger-Scott or the
	/// compressed Karabina squaring of <c>Fp12Element</c>, both wrong outside it.
	/// </remarks>
	public static Fp12Element HardPart(Fp12Element f) {
		// g0 = f^((x - 1)^2 / 3) = h^(|x| + 1) with h = f^((1 - x) / 3). This
		// is the only step that differs from the 3*hard variant; it replaces
		// f^((x - 1)^2) and absorbs the /3. The 63-bit (1 - x) / 3 is dense
		// (28 set bits), so h uses the Granger-Scott power over a width-4 NAF;
		// the power by the sparse |x| uses compressed squaring like expByX.
		Fp12Element h = f.CyclotomicPow(ONE_MINUS_X_OVER_3);
		Fp12Element g0 = h.CyclotomicPowCompressed(ABS_X).Mul(h);
		// g1 = g0^(x + p) = g0^x * g0^p.
		Fp12Element g1 = ExpByX(g0).Mul(g0.Frobenius());
		// g2 = g1^(x^2 + p^2 - 1) = g1^(x^2) * g1^(p^2) * g1^(-1).
		Fp12Element g1XSq = ExpByX(ExpByX(g1));
		Fp12Element g2 = g1XSq.Mul(g1.FrobeniusSquared()).Mul(g1.Conjugate());
		// result = g2 * f (the +1 term, vs +3 -> f^3 in the cube-factor variant).
		return g2.Mul(f);
	}

	/// <summary>
	/// In the cyclotomic subgroup of Fp&amp;sup12;, inversion is conjugation. So
	/// <c>f^x = f^(-|x|) = conjugate(f^|x|)</c> for our negative parameter x.
	/// The power uses Karabina's compressed squaring.
	/// </summary>
	private static Fp12Element ExpByX(Fp12Element f) {
		return f.CyclotomicPowCompressed(ABS_X).Conjugate();
	}

	/// <summary>
	/// Doubles <c>T = (X, Y, Z)</c> in place and returns <c>f</c> times the
	/// tangent line at <c>T</c> evaluated at <c>P = (xP, yP)</c>. T is in
	/// homogeneous projective coordinates (<c>x = X/Z</c>, <c>y = Y/Z</c>),
	/// where the doubling and its line cost 3 Fp&amp;sup2; multiplications and 6
	/// squarings (Costello, Lange and Naehrig, "Faster pairing computations on
	/// curves with high-degree twists", PKC 2010, as written out by Aranha et
	/// al., ePrint 2010/354, sec. 4), against 5 and 6 in Jacobian coordinates.
	/// </summary>
	/// <remarks>
	/// On the twist <c>y^2 = x^3 + b'</c>, <c>b' = 4(1 + I)</c>, the doubled
	/// point is <c>X3 = XY/2 (Y^2 - 9b'Z^2)</c>,
	/// <c>Y3 = ((Y^2 + 9b'Z^2)/2)^2 - 27b'^2 Z^4</c>, <c>Z3 = 2Y^3 Z</c>, here
	/// all multiplied by 4 to avoid the halvings. The tangent has slope
	/// <c>3x^2 / 2y</c>; after untwisting and multiplying by <c>w^3</c> its
	/// value at <c>P</c> is <c>(lambda*x - y) - lambda*xP*v + yP*v*w</c>.
	/// Scaled by <c>2YZ</c> and reduced with the curve equation
	/// <c>Y^2 Z = X^3 + b'Z^3</c>, the three coefficients are
	/// <c>Y^2 - 3b'Z^2</c>, <c>-3X^2*xP</c> and <c>2YZ*yP</c>. Any Fp&amp;sup2;
	/// factor on a line is removed by the final exponentiation.
	/// </remarks>
	private static Fp12Element DoublingStep(Fp12Element f, Fp2Element[] t, int[] negXP, int[] yP) {
		Fp2Element x1 = t[0];
		Fp2Element y1 = t[1];
		Fp2Element z1 = t[2];
		if (y1.IsZero) {
			throw new System.ArithmeticException("Miller loop doubled a point of order 2: G2 input not in the subgroup");
		}
		Fp2Element b = y1.Square();
		Fp2Element c = z1.Square();
		Fp2Element e = c.Add(c).Add(c).MulByNonResidue();
		e = e.Add(e);
		e = e.Add(e);
		// 3b'Z^2
		Fp2Element f3 = e.Add(e).Add(e);
		// 9b'Z^2
		Fp2Element h = y1.Add(z1).Square().Sub(b).Sub(c);
		// 2YZ
		Fp2Element j = x1.Square();
		Fp2Element ee = e.Square();
		Fp2Element xy = x1.Mul(y1);
		Fp2Element x3 = xy.Add(xy).Mul(b.Sub(f3));
		Fp2Element ee12 = ee.Add(ee).Add(ee);
		ee12 = ee12.Add(ee12);
		ee12 = ee12.Add(ee12);
		Fp2Element y3 = b.Add(f3).Square().Sub(ee12);
		Fp2Element z3 = b.Mul(h);
		z3 = z3.Add(z3);
		z3 = z3.Add(z3);
		Fp2Element l0 = b.Sub(e);
		Fp2Element l1 = j.Add(j).Add(j).MulFp(negXP);
		Fp2Element l4 = h.MulFp(yP);
		t[0] = x3;
		t[1] = y3;
		t[2] = z3;
		return f.MulBy014(l0, l1, l4);
	}

	/// <summary>
	/// Adds the affine <c>Q = (xQ, yQ)</c> to <c>T = (X, Y, Z)</c> in place
	/// (homogeneous projective, mixed) and returns <c>f</c> times the line
	/// through <c>T</c> and <c>Q</c> evaluated at <c>P</c>.
	/// </summary>
	/// <remarks>
	/// With <c>theta = Y - yQ*Z</c>, <c>lambda = X - xQ*Z</c>, so that the
	/// slope is <c>theta / lambda</c>, the sum is <c>X3 = lambda*H</c>,
	/// <c>Y3 = theta*(G - H) - E*Y</c>, <c>Z3 = Z*E</c>, where
	/// <c>E = lambda^3</c>, <c>G = X*lambda^2</c> and
	/// <c>H = E + Z*theta^2 - 2G</c>. The untwisted line, multiplied by
	/// <c>w^3</c>, is <c>(slope*xQ - yQ) - slope*xP*v + yP*v*w</c>; scaled by
	/// <c>lambda</c> its coefficients are <c>theta*xQ - lambda*yQ</c>,
	/// <c>-theta*xP</c> and <c>lambda*yP</c>.
	/// </remarks>
	private static Fp12Element AdditionStep(Fp12Element f, Fp2Element[] t, Fp2Element xQ, Fp2Element yQ, int[] negXP, int[] yP) {
		Fp2Element x1 = t[0];
		Fp2Element y1 = t[1];
		Fp2Element z1 = t[2];
		Fp2Element theta = y1.Sub(yQ.Mul(z1));
		Fp2Element lambda = x1.Sub(xQ.Mul(z1));
		if (lambda.IsZero) {
			// T = +-Q: impossible for Q of prime order r, since T = [k]Q with 1 < k < r.
			throw new System.ArithmeticException("Miller loop reached T = +-Q: G2 input not in the subgroup");
		}
		Fp2Element c = theta.Square();
		Fp2Element d = lambda.Square();
		Fp2Element e = lambda.Mul(d);
		Fp2Element g = x1.Mul(d);
		Fp2Element h = e.Add(z1.Mul(c)).Sub(g.Add(g));
		Fp2Element x3 = lambda.Mul(h);
		Fp2Element y3 = theta.Mul(g.Sub(h)).Sub(e.Mul(y1));
		Fp2Element z3 = z1.Mul(e);
		Fp2Element l0 = theta.Mul(xQ).Sub(lambda.Mul(yQ));
		Fp2Element l1 = theta.MulFp(negXP);
		Fp2Element l4 = lambda.MulFp(yP);
		t[0] = x3;
		t[1] = y3;
		t[2] = z3;
		return f.MulBy014(l0, l1, l4);
	}

	static Bls12_381Pairing() {
		ABS_X = new BigInteger("d201000000010000", 16);
		HardExponent = Fp2Element.P.Pow(4).Subtract(Fp2Element.P.Pow(2)).Add(BigInteger.ONE).Divide(Bls12_381G1.Order);
		X = ABS_X.Negate();
		{
			BigInteger[] divRem = BigInteger.ONE.Subtract(X).DivideAndRemainder(BigInteger.ValueOf(3));
			if (divRem[1].Signum() != 0) {
				throw new System.InvalidOperationException("1 - x must be divisible by 3 for BLS12 family");
			}
			ONE_MINUS_X_OVER_3 = divRem[0];
		}
	}
}
