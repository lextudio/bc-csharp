namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Fast subgroup-membership tests for BLS12-381 G1 and G2, replacing the
/// naive <c>[r] * P == 0</c> scalar multiplication (255-bit).
/// </summary>
/// <remarks>
/// <para>
/// For G1: the GLV endomorphism &amp;sigma;(x, y) = (&amp;beta;&amp;middot;x, y), where
/// &amp;beta; is the primitive cube root of unity in Fp for which &amp;sigma; has
/// eigenvalue -x&amp;sup2; on G1. The test <c>σ(P) == [-x²] P</c> holds if and
/// only if P has order r (M. Scott, "A note on group membership tests for G1,
/// G2 and GT on BLS pairing-friendly curves", IACR ePrint 2021/1130), and
/// <c>[x²] P</c> is two multiplications by the 64-bit |x|, which has only six
/// bits set.
/// </para><para>
/// For G2: the untwist-Frobenius-twist endomorphism &amp;psi; has eigenvalue
/// x (the BLS parameter) on G2. The test <c>ψ(P) == [x] P</c> reduces
/// the scalar to ~64 bits, and &amp;psi; itself is essentially free
/// (one Fp&amp;sup2; conjugation + one Fp&amp;sup2; multiplication per coordinate).
/// </para><para>
/// Both checks assume the input is already on the corresponding curve;
/// verifying the curve equation is the caller's responsibility (and is done
/// implicitly by <see cref="Bls12_381G2Point.Of"/> for G2 and by
/// <see cref="Bls12_381BasicScheme.KeyValidate"/> for G1).</para>
/// </remarks>
public partial class Bls12_381SubgroupCheck {
	/// <summary>BLS12-381 trace parameter x: -0xd201000000010000.</summary>
	private static readonly BigInteger X;

	/// <summary>|x|, the absolute value of the trace parameter.</summary>
	private static readonly BigInteger ABS_X;

	/// <summary>
	/// Primitive cube root of unity in Fp: &amp;beta; satisfies
	/// &amp;beta;&amp;sup2; + &amp;beta; + 1 &amp;equiv; 0 (mod p). Of the two roots,
	/// <c>(-1 ± sqrt(-3))/2</c>, the static initialiser takes the one for
	/// which &amp;sigma; acts as <c>[-x²]</c> on the generator, the direction
	/// the G1 test needs, and sanity-checks &amp;beta;&amp;sup2; + &amp;beta; + 1 &amp;equiv; 0.
	/// </summary>
	private static readonly BigInteger BETA;

	/// <summary>&amp;psi; coefficient for G2 x-coordinate: 1 / ((1 + I)^((p - 1) / 3)) in Fp&amp;sup2;.</summary>
	private static readonly Fp2Element PSI_X;

	/// <summary>&amp;psi; coefficient for G2 y-coordinate: 1 / ((1 + I)^((p - 1) / 2)) in Fp&amp;sup2;.</summary>
	private static readonly Fp2Element PSI_Y;

	private Bls12_381SubgroupCheck() {
	}

	/// <summary>The GLV endomorphism on G1: &amp;sigma;(x, y) = (&amp;beta;&amp;middot;x, y).</summary>
	/// <remarks>
	/// Exposed for cross-package layered testing (the test classes live in
	/// <c>org.bouncycastle.crypto.hash2curve.test</c> and need direct access
	/// to the endomorphism for verification against the naive
	/// <c>[r] * P == 0</c> check). Not part of the intended public API of
	/// this class — production callers should use <see cref="Bls12_381SubgroupCheck.IsInG1Subgroup"/>.
	/// </remarks>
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

	/// <summary>
	/// The untwist-Frobenius-twist endomorphism on G2:
	/// <c>(x, y) -&gt; (conjugate(x) * PSI_X, conjugate(y) * PSI_Y)</c>.
	/// </summary>
	/// <remarks>
	/// Exposed for cross-package layered testing (see <see cref="Bls12_381SubgroupCheck.SigmaG1"/> for
	/// the rationale). Not part of the intended public API of this class —
	/// production callers should use <see cref="Bls12_381SubgroupCheck.IsInG2Subgroup"/>.
	/// </remarks>
	public static Bls12_381G2Point PsiG2(Bls12_381G2Point p) {
		if (p.IsInfinity) {
			return p;
		}
		return Bls12_381G2Point.OfUnchecked(p.X().Frobenius().Mul(PSI_X), p.Y().Frobenius().Mul(PSI_Y));
	}

	/// <summary>Test G1 prime-order subgroup membership.</summary>
	/// <remarks>
	/// Returns <c>true</c> iff <c>σ(P) == [-x²] P</c>, which is
	/// equivalent to <c>[r] P == 0</c> for any P on E(Fp).
	/// </remarks>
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

	/// <summary>
	/// <c>(beta * x, y) == -[x²](x, y)</c> for an affine point (x, y) on E(Fp),
	/// with <c>[x²]</c> computed as two multiplications by |x| in Jacobian
	/// coordinates and compared without an inversion: <c>(X, Y, Z)</c>
	/// equals <c>(beta * x, -y)</c> iff <c>X == beta * x * Z²</c> and
	/// <c>Y == -y * Z³</c>. The left side is never the point at infinity.
	/// </summary>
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

	/// <summary><c>[|x|] P</c> by left-to-right double-and-add: 63 doublings, 5 additions.</summary>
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

	/// <summary>dbl-2009-l (Explicit-Formulas Database) for a = 0: 2M + 5S. Infinity doubles to infinity.</summary>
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

	/// <summary>
	/// add-2007-bl (Explicit-Formulas Database): 11M + 5S. Handles either
	/// input at infinity and the doubling and inverse cases, which the
	/// formula does not. Those branches depend on the point, which is public.
	/// </summary>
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

	/// <summary>Test G2 prime-order subgroup membership.</summary>
	/// <remarks>
	/// Returns <c>true</c> iff <c>ψ(P) == [x] P</c>, which is
	/// equivalent to <c>[r] P == 0</c> for any P on E'(Fp&amp;sup2;).
	/// </remarks>
	public static bool IsInG2Subgroup(Bls12_381G2Point p) {
		if (p == null) {
			return false;
		}
		if (p.IsInfinity) {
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
