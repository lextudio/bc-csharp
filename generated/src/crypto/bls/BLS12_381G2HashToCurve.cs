namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using H2cUtils = Org.BouncyCastle.Crypto.Hash2curve.H2cUtils;
using IMessageExpansion = Org.BouncyCastle.Crypto.Hash2curve.IMessageExpansion;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using XmdMessageExpansion = Org.BouncyCastle.Crypto.Hash2curve.Impl.XmdMessageExpansion;

/*
 * Implementation of the BLS12381G2_XMD:SHA-256_SSWU_RO_ hash-to-curve suite
 * (RFC 9380 sec. 8.8.2): a deterministic, uniform map from a byte string and
 * a domain-separation tag to a point in the BLS12-381 G2 prime-order
 * subgroup.
 * <p>
 * Pipeline:
 * <ol>
 *   <li>{@code expand_message_xmd(msg, dst, 256)} produces 256 bytes (count=2,
 *       m=2, L=64).</li>
 *   <li>The bytes are split into two Fp^2 elements u[0], u[1].</li>
 *   <li>Each is run through SSWU on the 3-isogenous helper curve E' (with
 *       A' = 240*I, B' = 1012*(1+I), Z = -(2+I)).</li>
 *   <li>The results are mapped to E by the iso_3 rational map (RFC 9380
 *       App. E.3).</li>
 *   <li>The two G2 points are added, and the cofactor is cleared by
 *       scalar-multiplication by h_eff.</li>
 * </ol>
 */
public partial class Bls12_381G2HashToCurve {
	private const int L = 64;

	private const int K = 128;

	/* A' coefficient of the SSWU helper curve E': 240 * I. */
	private static readonly Fp2Element A_PRIME;

	/* B' coefficient of E': 1012 * (1 + I). */
	private static readonly Fp2Element B_PRIME;

	/* SSWU Z parameter: -(2 + I). */
	private static readonly Fp2Element Z;

	/* (p + 1) / 4: in Fp, a^((p+1)/4) is a square root of a whenever a is a square (p = 3 mod 4). */
	private static readonly BigInteger SQRT_EXP;

	/* (p - 3) / 4: an inverse square root exponent, up to the quadratic character of the input. */
	private static readonly BigInteger INV_SQRT_EXP;

	/* 1/2 in Fp. */
	private static readonly BigInteger HALF;

	/*
	 * A square root of -N(Z) = -5 in Fp. Z is not a square in Fp^2, so its norm 5
	 * is not a square in Fp; neither is -1 (p = 3 mod 4), so -5 is.
	 */
	private static readonly BigInteger SQRT_MINUS_NORM_Z;

	/* The BLS12-381 parameter x = -0xd201000000010000 (RFC 9380 App. G.3 c1). */
	private static readonly BigInteger X;

	/* iso_3 x_num coefficients k_(1,0..3). */
	private static readonly Fp2Element[] K1;

	/* iso_3 x_den coefficients k_(2,0..1) (leading 1 is implicit per RFC 9380). */
	private static readonly Fp2Element[] K2;

	/* iso_3 y_num coefficients k_(3,0..3). */
	private static readonly Fp2Element[] K3;

	/* iso_3 y_den coefficients k_(4,0..2) (leading 1 is implicit per RFC 9380). */
	private static readonly Fp2Element[] K4;

	private readonly byte[] dst;

	private readonly IMessageExpansion messageExpansion;

	public Bls12_381G2HashToCurve(byte[] dst) {
		this.dst = Arrays.Clone(dst);
		this.messageExpansion = new XmdMessageExpansion(Sha256Digest.NewInstance(), K);
	}

	public virtual Bls12_381G2Point HashToCurve(byte[] message) {
		Fp2Element[] u = HashToField(message);
		Bls12_381G2Point q0 = MapToCurveAndIso3(u[0]);
		Bls12_381G2Point q1 = MapToCurveAndIso3(u[1]);
		Bls12_381G2Point r = q0.Add(q1);
		return ClearCofactor(r);
	}

	/*
	 * {@code h_eff * P} by the endomorphism method of Budroni and Pintore
	 * (RFC 9380 App. G.3, {@code clear_cofactor_bls12381_g2}):
	 * {@code [x^2 - x - 1]P + [x - 1]psi(P) + psi^2(2P)}, using two scalar
	 * multiplications by the 64-bit x instead of one by the 636-bit
	 * {@code h_eff}. Package-private so the test tree can check it against
	 * {@code P.multiply(BLS12_381G2.H_EFF)}.
	 */
	internal static Bls12_381G2Point ClearCofactor(Bls12_381G2Point p) {
		Bls12_381G2Point t1 = p.Multiply(X);
		Bls12_381G2Point t2 = Bls12_381SubgroupCheck.PsiG2(p);
		Bls12_381G2Point t3 = Bls12_381SubgroupCheck.PsiG2(Bls12_381SubgroupCheck.PsiG2(p.DoublePoint()));
		t3 = t3.Add(t2.Negate());
		t2 = t1.Add(t2).Multiply(X);
		t3 = t3.Add(t2).Add(t1.Negate());
		return t3.Add(p.Negate());
	}

	/*
	 * Stage 1: expands {@code message} into two Fp&sup2; field elements per
	 * RFC 9380 sec. 5.3. Exposed for layered testing and for callers that
	 * want the raw field elements without the curve mapping.
	 */
	public virtual Fp2Element[] HashToField(byte[] message) {
		byte[] uniformBytes = messageExpansion.ExpandMessage(message, dst, 2 * 2 * L);
		Fp2Element[] u = new Fp2Element[2];
		for (int i = 0; i < 2; ++i) {
			BigInteger c0 = H2cUtils.Os2ip(Arrays.CopyOfRange(uniformBytes, (2 * i) * L, (2 * i + 1) * L)).Mod(Fp2Element.P);
			BigInteger c1 = H2cUtils.Os2ip(Arrays.CopyOfRange(uniformBytes, (2 * i + 1) * L, (2 * i + 2) * L)).Mod(Fp2Element.P);
			u[i] = Fp2Element.Of(c0, c1);
		}
		return u;
	}

	/*
	 * Stages 2-3: simplified SWU on E' followed by iso_3 to E. Package-private
	 * so the test tree can check the RFC 9380 Q0 / Q1 intermediate values;
	 * returns a point on E that has not yet had its cofactor cleared, so it is
	 * generally not in the prime-order subgroup.
	 */
	internal virtual Bls12_381G2Point MapToCurveAndIso3(Fp2Element u) {
		// Simplified SWU on E' (RFC 9380 sec. F.2 / 6.6.3).
		Fp2Element tv1 = Z.Mul(u.Square());
		Fp2Element tv2 = tv1.Square().Add(tv1);
		Fp2Element tv3 = B_PRIME.Mul(tv2.Add(Fp2Element.ONE));
		Fp2Element tv4 = A_PRIME.Mul(tv2.IsZero() ? Z : tv2.Neg());
		Fp2Element gx1Num = tv3.Square().Add(A_PRIME.Mul(tv4.Square())).Mul(tv3).Add(B_PRIME.Mul(tv4.Square().Mul(tv4)));
		Fp2Element gx1Den = tv4.Square().Mul(tv4);
		// gx1 = gx1Num / gx1Den = gx1Num * gx1Den / gx1Den^2, so sqrt(gx1) =
		// sqrt(gx1Num * gx1Den) / gx1Den, and gx1Den = tv4^3: one inversion, of
		// tv4, serves x' and y' (RFC 9380 App. F.2, sqrt_ratio).
		Fp2Element tv4Inv = tv4.Inverse();
		Fp2Element denInv = tv4Inv.Square().Mul(tv4Inv);
		Fp2Element[] root = new Fp2Element[1];
		bool isSquare = SqrtOrSqrtZ(gx1Num.Mul(gx1Den), root);
		Fp2Element xPrime;
		Fp2Element yPrime;
		if (isSquare) {
			xPrime = tv3.Mul(tv4Inv);
			yPrime = root[0].Mul(denInv);
		}
		else {
			xPrime = tv1.Mul(tv3).Mul(tv4Inv);
			yPrime = tv1.Mul(u).Mul(root[0]).Mul(denInv);
		}
		// Any square root will do: the sign is fixed here, as RFC 9380 requires.
		if (u.Sgn0() != yPrime.Sgn0()) {
			yPrime = yPrime.Neg();
		}
		// iso_3 evaluation (RFC 9380 App. E.3), with one inversion for both denominators.
		Fp2Element xNum = Horner(K1, xPrime);
		Fp2Element xDen = Horner(K2, xPrime).Add(xPrime.Square());
		Fp2Element yNum = Horner(K3, xPrime);
		Fp2Element yDen = Horner(K4, xPrime).Add(xPrime.Square().Mul(xPrime));
		Fp2Element denProdInv = xDen.Mul(yDen).Inverse();
		Fp2Element x = xNum.Mul(denProdInv).Mul(yDen);
		Fp2Element y = yPrime.Mul(yNum).Mul(denProdInv).Mul(xDen);
		return Bls12_381G2Point.OfUnchecked(x, y);
	}

	/*
	 * Sets {@code root[0]} to a square root of {@code w} and returns true when
	 * {@code w} is a square in Fp^2; otherwise sets it to a square root of
	 * {@code Z * w} (a square, as Z is not) and returns false. This is
	 * RFC 9380's {@code sqrt_ratio(w, 1)} up to the choice of root.
	 * <p>
	 * Works in Fp, as p = 3 (mod 4) allows: {@code a + b*I} is a square exactly
	 * when its norm {@code a^2 + b^2} is a square in Fp, and then, with
	 * {@code g = sqrt(a^2 + b^2)}, one of {@code (a + g)/2} and {@code (a - g)/2}
	 * is a square {@code x0^2} and {@code x0 + (b / 2x0)*I} is a root. An
	 * inverse square root gives both coordinates with one further exponentiation
	 * and no inversion (see {@link #sqrtOfSquare}). That costs two exponentiations
	 * in Fp, against the two or three over Fp^2 (one with a 762-bit exponent) of
	 * {@link Fp2Element#isSquare} and {@link Fp2Element#sqrtOrNull}. Variable time,
	 * like the rest of this class; the input is derived from the public message.
	 * Package-private for the test tree.
	 */
	internal static bool SqrtOrSqrtZ(Fp2Element w, Fp2Element[] root) {
		BigInteger p = Fp2Element.P;
		BigInteger a = w.C0();
		BigInteger b = w.C1();
		BigInteger norm = a.Multiply(a).Add(b.Multiply(b)).Mod(p);
		BigInteger g = norm.ModPow(SQRT_EXP, p);
		bool isSquare = g.Multiply(g).Mod(p).Equals(norm);
		if (!isSquare) {
			// g^2 = -norm, and N(Z * w) = 5 * norm = (-5) * (-norm), so its root is sqrt(-5) * g.
			Fp2Element zw = Z.Mul(w);
			a = zw.C0();
			b = zw.C1();
			g = SQRT_MINUS_NORM_Z.Multiply(g).Mod(p);
		}
		root[0] = SqrtOfSquare(a, b, g);
		return isSquare;
	}

	/*
	 * A square root of the square {@code a + b*I}, given a square root {@code g} of its norm.
	 * <p>
	 * For {@code b != 0}, {@code delta = (a + g)/2} is nonzero, as
	 * {@code (a + g)/2 * (a - g)/2 = -b^2/4}. With {@code t = delta^((p-3)/4)},
	 * {@code epsilon = delta * t^2} is 1 or -1 (Euler's criterion), and
	 * {@code c = delta * t}, {@code d = b * t/2} satisfy {@code c^2 - d^2 = epsilon * a}
	 * and {@code 2*c*d = epsilon * b}, so {@code (c + d*I)^2 = epsilon * (a + b*I)}:
	 * the root is {@code c + d*I} when {@code c^2 = delta} (epsilon = 1) and
	 * {@code -I * (c + d*I) = d - c*I} otherwise. The method is from Michael Scott,
	 * "A note on the calculation of some functions in finite fields: Tricks of
	 * the Trade", IACR ePrint 2020/1497.
	 */
	private static Fp2Element SqrtOfSquare(BigInteger a, BigInteger b, BigInteger g) {
		BigInteger p = Fp2Element.P;
		if (b.Signum() == 0) {
			// a in Fp. s = a^((p+1)/4) has s^2 = a * a^((p-1)/2) = a or -a; in the
			// second case a is not a square in Fp and (s*I)^2 = -s^2 = a.
			BigInteger s = a.ModPow(SQRT_EXP, p);
			if (s.Multiply(s).Mod(p).Equals(a)) {
				return Fp2Element.Of(s, BigInteger.ZERO);
			}
			return Fp2Element.Of(BigInteger.ZERO, s);
		}
		// b != 0: one inverse square root exponentiation gives both coordinates, up to a rotation by -I.
		BigInteger delta = a.Add(g).Multiply(HALF).Mod(p);
		BigInteger t = delta.ModPow(INV_SQRT_EXP, p);
		BigInteger c = delta.Multiply(t).Mod(p);
		BigInteger d = b.Multiply(t).Multiply(HALF).Mod(p);
		if (c.Multiply(c).Mod(p).Equals(delta)) {
			return Fp2Element.Of(c, d);
		}
		return Fp2Element.Of(d, p.Subtract(c));
	}

	/*
	 * Horner evaluation of {@code coeffs[n-1]*x^(n-1) + ... + coeffs[1]*x + coeffs[0]}.
	 */
	private static Fp2Element Horner(Fp2Element[] coeffs, Fp2Element x) {
		Fp2Element acc = coeffs[coeffs.Length - 1];
		for (int i = coeffs.Length - 2; i >= 0; --i) {
			acc = acc.Mul(x).Add(coeffs[i]);
		}
		return acc;
	}

	static Bls12_381G2HashToCurve() {
		A_PRIME = Fp2Element.Of(0, 240);
		B_PRIME = Fp2Element.Of(1012, 1012);
		Z = Fp2Element.Of(-2, -1);
		SQRT_EXP = Fp2Element.P.Add(BigInteger.ONE).ShiftRight(2);
		INV_SQRT_EXP = Fp2Element.P.Subtract(BigIntegers.THREE).ShiftRight(2);
		HALF = BigInteger.ValueOf(2).ModInverse(Fp2Element.P);
		{
			BigInteger p = Fp2Element.P;
			BigInteger minusNormZ = p.Subtract(Z.C0().Multiply(Z.C0()).Add(Z.C1().Multiply(Z.C1())).Mod(p));
			SQRT_MINUS_NORM_Z = minusNormZ.ModPow(SQRT_EXP, p);
			if (!SQRT_MINUS_NORM_Z.Multiply(SQRT_MINUS_NORM_Z).Mod(p).Equals(minusNormZ)) {
				throw new System.InvalidOperationException("-N(Z) must be a square in Fp");
			}
		}
		X = new BigInteger("-d201000000010000", 16);
		K1 = new Fp2Element[] { Fp2Element.Of(new BigInteger("5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97d6", 16), new BigInteger("5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97d6", 16)), Fp2Element.Of(BigInteger.ZERO, new BigInteger("11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71a", 16)), Fp2Element.Of(new BigInteger("11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71e", 16), new BigInteger("8ab05f8bdd54cde190937e76bc3e447cc27c3d6fbd7063fcd104635a790520c0a395554e5c6aaaa9354ffffffffe38d", 16)), Fp2Element.Of(new BigInteger("171d6541fa38ccfaed6dea691f5fb614cb14b4e7f4e810aa22d6108f142b85757098e38d0f671c7188e2aaaaaaaa5ed1", 16), BigInteger.ZERO) };
		K2 = new Fp2Element[] { Fp2Element.Of(BigInteger.ZERO, new BigInteger("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa63", 16)), Fp2Element.Of(BigInteger.ValueOf(0xc), new BigInteger("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa9f", 16)) };
		K3 = new Fp2Element[] { Fp2Element.Of(new BigInteger("1530477c7ab4113b59a4c18b076d11930f7da5d4a07f649bf54439d87d27e500fc8c25ebf8c92f6812cfc71c71c6d706", 16), new BigInteger("1530477c7ab4113b59a4c18b076d11930f7da5d4a07f649bf54439d87d27e500fc8c25ebf8c92f6812cfc71c71c6d706", 16)), Fp2Element.Of(BigInteger.ZERO, new BigInteger("5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97be", 16)), Fp2Element.Of(new BigInteger("11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71c", 16), new BigInteger("8ab05f8bdd54cde190937e76bc3e447cc27c3d6fbd7063fcd104635a790520c0a395554e5c6aaaa9354ffffffffe38f", 16)), Fp2Element.Of(new BigInteger("124c9ad43b6cf79bfbf7043de3811ad0761b0f37a1e26286b0e977c69aa274524e79097a56dc4bd9e1b371c71c718b10", 16), BigInteger.ZERO) };
		K4 = new Fp2Element[] { Fp2Element.Of(new BigInteger("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa8fb", 16), new BigInteger("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa8fb", 16)), Fp2Element.Of(BigInteger.ZERO, new BigInteger("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa9d3", 16)), Fp2Element.Of(BigInteger.ValueOf(0x12), new BigInteger("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa99", 16)) };
	}
}
