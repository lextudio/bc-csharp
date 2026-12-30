namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * Fast subgroup-membership tests for BLS12-381 G1 and G2, replacing the
 * naive {@code [r] * P == 0} scalar multiplication (255-bit).
 * <p>
 * For G1: the GLV endomorphism &sigma;(x, y) = (&beta;&middot;x, y), where
 * &beta; is the primitive cube root of unity in Fp for which &sigma; has
 * eigenvalue -x&sup2; on G1. The test {@code σ(P) == [-x²] P} holds if and
 * only if P has order r (M. Scott, "A note on group membership tests for G1,
 * G2 and GT on BLS pairing-friendly curves", IACR ePrint 2021/1130), and
 * {@code [x²] P} is two multiplications by the 64-bit |x|, which has only six
 * bits set.
 * <p>
 * For G2: the untwist-Frobenius-twist endomorphism &psi; has eigenvalue
 * x (the BLS parameter) on G2. The test {@code ψ(P) == [x] P} reduces
 * the scalar to ~64 bits, and &psi; itself is essentially free
 * (one Fp&sup2; conjugation + one Fp&sup2; multiplication per coordinate).
 * <p>
 * Both checks assume the input is already on the corresponding curve;
 * verifying the curve equation is the caller's responsibility (and is done
 * implicitly by {@link BLS12_381G2Point#of} for G2 and by
 * {@link BLS12_381BasicScheme#keyValidate} for G1).
 */
public partial class Bls12_381SubgroupCheck {
	/* BLS12-381 trace parameter x: -0xd201000000010000. */
	private static readonly BigInteger X;

	/* |x|, the absolute value of the trace parameter. */
	private static readonly BigInteger ABS_X;

	/*
	 * Primitive cube root of unity in Fp: &beta; satisfies
	 * &beta;&sup2; + &beta; + 1 &equiv; 0 (mod p). Of the two roots,
	 * {@code (-1 ± sqrt(-3))/2}, the static initialiser takes the one for
	 * which &sigma; acts as {@code [-x²]} on the generator, the direction
	 * the G1 test needs, and sanity-checks &beta;&sup2; + &beta; + 1 &equiv; 0.
	 */
	private static readonly BigInteger BETA;

	/* &psi; coefficient for G2 x-coordinate: 1 / ((1 + I)^((p - 1) / 3)) in Fp&sup2;. */
	private static readonly Fp2Element PSI_X;

	/* &psi; coefficient for G2 y-coordinate: 1 / ((1 + I)^((p - 1) / 2)) in Fp&sup2;. */
	private static readonly Fp2Element PSI_Y;

	private Bls12_381SubgroupCheck() {
	}

	/*
	 * The GLV endomorphism on G1: &sigma;(x, y) = (&beta;&middot;x, y).
	 * <p>
	 * Exposed for cross-package layered testing (the test classes live in
	 * {@code org.bouncycastle.crypto.hash2curve.test} and need direct access
	 * to the endomorphism for verification against the naive
	 * {@code [r] * P == 0} check). Not part of the intended public API of
	 * this class — production callers should use {@link #isInG1Subgroup}.
	 */
	public static ECPoint SigmaG1(ECPoint p) {
		if (p.IsInfinity) {
			return p;
		}
		ECPoint normalised = p.Normalize();
		BigInteger x = normalised.AffineXCoord.ToBigInteger();
		BigInteger y = normalised.AffineYCoord.ToBigInteger();
		BigInteger xBeta = x.Multiply(BETA).Mod(Fp2Element.P);
		return normalised.Curve.CreatePoint(xBeta, y);
	}

	/*
	 * The untwist-Frobenius-twist endomorphism on G2:
	 * {@code (x, y) -> (conjugate(x) * PSI_X, conjugate(y) * PSI_Y)}.
	 * <p>
	 * Exposed for cross-package layered testing (see {@link #sigmaG1} for
	 * the rationale). Not part of the intended public API of this class —
	 * production callers should use {@link #isInG2Subgroup}.
	 */
	public static Bls12_381G2Point PsiG2(Bls12_381G2Point p) {
		if (p.IsInfinity()) {
			return p;
		}
		return Bls12_381G2Point.OfUnchecked(p.X().Frobenius().Mul(PSI_X), p.Y().Frobenius().Mul(PSI_Y));
	}

	/*
	 * Test G1 prime-order subgroup membership.
	 * <p>
	 * Returns {@code true} iff {@code σ(P) == [-x²] P}, which is
	 * equivalent to {@code [r] P == 0} for any P on E(Fp).
	 */
	public static bool IsInG1Subgroup(ECPoint p) {
		if (p == null) {
			return false;
		}
		if (p.IsInfinity) {
			return true;
		}
		ECPoint normalised = p.Normalize();
		return SigmaIsMinusXSquared(normalised.AffineXCoord.ToBigInteger(), normalised.AffineYCoord.ToBigInteger(), BETA);
	}

	/*
	 * {@code (beta * x, y) == -[x²](x, y)} for an affine point (x, y) on E(Fp),
	 * with {@code [x²]} computed as two multiplications by |x| in Jacobian
	 * coordinates and compared without an inversion: {@code (X, Y, Z)}
	 * equals {@code (beta * x, -y)} iff {@code X == beta * x * Z²} and
	 * {@code Y == -y * Z³}. The left side is never the point at infinity.
	 */
	private static bool SigmaIsMinusXSquared(BigInteger x, BigInteger y, BigInteger beta) {
		int[] xe = Fp(x);
		int[] ye = Fp(y);
		int[][] q = JacobianMulAbsX(JacobianMulAbsX(new int[][] { xe, ye, global::Org.BouncyCastle.Crypto.Bls.Fp.ONE }));
		if (global::Org.BouncyCastle.Crypto.Bls.Fp.IsZero(q[2], 0)) {
			return false;
		}
		int[] zz = Sqr(q[2]);
		return global::Org.BouncyCastle.Crypto.Bls.Fp.Eq(q[0], 0, Mul(Mul(Fp(beta), xe), zz), 0) & global::Org.BouncyCastle.Crypto.Bls.Fp.Eq(q[1], 0, Neg(Mul(ye, Mul(zz, q[2]))), 0);
	}

	private static int[] Fp(BigInteger a) {
		int[] z = new int[global::Org.BouncyCastle.Crypto.Bls.Fp.SIZE];
		global::Org.BouncyCastle.Crypto.Bls.Fp.FromBigInteger(a, z, 0);
		return z;
	}

	private static int[] Mul(int[] a, int[] b) {
		int[] z = new int[global::Org.BouncyCastle.Crypto.Bls.Fp.SIZE];
		global::Org.BouncyCastle.Crypto.Bls.Fp.Mul(a, 0, b, 0, z, 0);
		return z;
	}

	private static int[] Sqr(int[] a) {
		int[] z = new int[global::Org.BouncyCastle.Crypto.Bls.Fp.SIZE];
		global::Org.BouncyCastle.Crypto.Bls.Fp.Sqr(a, 0, z, 0);
		return z;
	}

	private static int[] Add(int[] a, int[] b) {
		int[] z = new int[global::Org.BouncyCastle.Crypto.Bls.Fp.SIZE];
		global::Org.BouncyCastle.Crypto.Bls.Fp.Add(a, 0, b, 0, z, 0);
		return z;
	}

	private static int[] Sub(int[] a, int[] b) {
		int[] z = new int[global::Org.BouncyCastle.Crypto.Bls.Fp.SIZE];
		global::Org.BouncyCastle.Crypto.Bls.Fp.Sub(a, 0, b, 0, z, 0);
		return z;
	}

	private static int[] Neg(int[] a) {
		int[] z = new int[global::Org.BouncyCastle.Crypto.Bls.Fp.SIZE];
		global::Org.BouncyCastle.Crypto.Bls.Fp.Neg(a, 0, z, 0);
		return z;
	}

	/* {@code [|x|] P} by left-to-right double-and-add: 63 doublings, 5 additions. */
	private static int[][] JacobianMulAbsX(int[][] p) {
		int[][] r = p;
		for (int i = ABS_X.BitLength() - 2; i >= 0; --i) {
			r = JacobianDouble(r);
			if (ABS_X.TestBit(i)) {
				r = JacobianAdd(r, p);
			}
		}
		return r;
	}

	/* dbl-2009-l (Explicit-Formulas Database) for a = 0: 2M + 5S. Infinity doubles to infinity. */
	private static int[][] JacobianDouble(int[][] p) {
		int[] x1 = p[0];
		int[] y1 = p[1];
		int[] z1 = p[2];
		int[] a = Sqr(x1);
		int[] b = Sqr(y1);
		int[] c = Sqr(b);
		int[] t = Sub(Sub(Sqr(Add(x1, b)), a), c);
		int[] d = Add(t, t);
		int[] e = Add(Add(a, a), a);
		int[] x3 = Sub(Sqr(e), Add(d, d));
		int[] c8 = Add(c, c);
		c8 = Add(c8, c8);
		c8 = Add(c8, c8);
		int[] y3 = Sub(Mul(e, Sub(d, x3)), c8);
		int[] yz = Mul(y1, z1);
		return new int[][] { x3, y3, Add(yz, yz) };
	}

	/*
	 * add-2007-bl (Explicit-Formulas Database): 11M + 5S. Handles either
	 * input at infinity and the doubling and inverse cases, which the
	 * formula does not. Those branches depend on the point, which is public.
	 */
	private static int[][] JacobianAdd(int[][] p, int[][] q) {
		int[] x1 = p[0];
		int[] y1 = p[1];
		int[] z1 = p[2];
		int[] x2 = q[0];
		int[] y2 = q[1];
		int[] z2 = q[2];
		if (global::Org.BouncyCastle.Crypto.Bls.Fp.IsZero(z1, 0)) {
			return q;
		}
		if (global::Org.BouncyCastle.Crypto.Bls.Fp.IsZero(z2, 0)) {
			return p;
		}
		int[] z1z1 = Sqr(z1);
		int[] z2z2 = Sqr(z2);
		int[] u1 = Mul(x1, z2z2);
		int[] u2 = Mul(x2, z1z1);
		int[] s1 = Mul(Mul(y1, z2), z2z2);
		int[] s2 = Mul(Mul(y2, z1), z1z1);
		int[] h = Sub(u2, u1);
		int[] sy = Sub(s2, s1);
		if (global::Org.BouncyCastle.Crypto.Bls.Fp.IsZero(h, 0)) {
			// Same x: P + P is a doubling, P + (-P) is infinity.
			return global::Org.BouncyCastle.Crypto.Bls.Fp.IsZero(sy, 0) ? JacobianDouble(p) : new int[][] { global::Org.BouncyCastle.Crypto.Bls.Fp.ONE, global::Org.BouncyCastle.Crypto.Bls.Fp.ONE, new int[global::Org.BouncyCastle.Crypto.Bls.Fp.SIZE] };
		}
		int[] h2 = Add(h, h);
		int[] i = Sqr(h2);
		int[] j = Mul(h, i);
		int[] r = Add(sy, sy);
		int[] v = Mul(u1, i);
		int[] x3 = Sub(Sub(Sqr(r), j), Add(v, v));
		int[] s1j = Mul(s1, j);
		int[] y3 = Sub(Mul(r, Sub(v, x3)), Add(s1j, s1j));
		int[] zs = Sqr(Add(z1, z2));
		int[] z3 = Mul(Sub(Sub(zs, z1z1), z2z2), h);
		return new int[][] { x3, y3, z3 };
	}

	/*
	 * Test G2 prime-order subgroup membership.
	 * <p>
	 * Returns {@code true} iff {@code ψ(P) == [x] P}, which is
	 * equivalent to {@code [r] P == 0} for any P on E'(Fp&sup2;).
	 */
	public static bool IsInG2Subgroup(Bls12_381G2Point p) {
		if (p == null) {
			return false;
		}
		if (p.IsInfinity()) {
			return true;
		}
		return PsiG2(p).Equals(p.Multiply(X));
	}

	static Bls12_381SubgroupCheck() {
		X = new BigInteger("-d201000000010000", 16);
		ABS_X = X.Negate();
		{
			BigInteger p = Fp2Element.P;
			// β = (-1 + sqrt(-3)) / 2 in Fp.
			BigInteger negThree = p.Subtract(BigInteger.ValueOf(3));
			BigInteger sqrtNegThree = negThree.ModPow(p.Add(BigInteger.ONE).ShiftRight(2), p);
			if (!sqrtNegThree.Multiply(sqrtNegThree).Mod(p).Equals(negThree)) {
				throw new System.InvalidOperationException("could not derive sqrt(-3) in Fp");
			}
			BigInteger half = BigInteger.ValueOf(2).ModInverse(p);
			BigInteger beta = sqrtNegThree.Subtract(BigInteger.ONE).Multiply(half).Mod(p);
			if (beta.Multiply(beta).Add(beta).Add(BigInteger.ONE).Mod(p).Signum() != 0) {
				throw new System.InvalidOperationException("derived beta does not satisfy beta^2 + beta + 1 = 0");
			}
			// The other cube root, beta^2 = -1 - beta, gives sigma^2 with eigenvalue x^2 - 1.
			ECPoint g = Bls12_381G1.GetGenerator(Bls12_381G1.CreateCurve());
			BigInteger gx = g.AffineXCoord.ToBigInteger();
			BigInteger gy = g.AffineYCoord.ToBigInteger();
			if (!SigmaIsMinusXSquared(gx, gy, beta)) {
				beta = p.Subtract(BigInteger.ONE).Subtract(beta);
				if (!SigmaIsMinusXSquared(gx, gy, beta)) {
					throw new System.InvalidOperationException("neither cube root of unity gives sigma = [-x^2] on G1");
				}
			}
			BETA = beta;
			Fp2Element nonResidue = Fp2Element.Of(1, 1);
			PSI_X = nonResidue.ModPow(p.Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(3))).Inverse();
			PSI_Y = nonResidue.ModPow(p.Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(2))).Inverse();
		}
	}
}
