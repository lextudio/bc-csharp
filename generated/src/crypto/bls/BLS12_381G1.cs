namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FpCurve = Org.BouncyCastle.Math.EC.FpCurve;
using Nat = Org.BouncyCastle.Math.Raw.Nat;

/// <summary>
/// Curve parameters for BLS12-381 G1, the prime-order subgroup of <c>E(Fp)</c>
/// defined by <c>y^2 = x^3 + 4</c> over <c>Fp</c>, as standardised in
/// draft-irtf-cfrg-bls-signature and RFC 9380 sec. 8.8.1.
/// </summary>
/// <remarks>
/// The curve is exposed via the standard <see cref="FpCurve"/> (BigInteger-backed)
/// so that hash-to-curve and other G1-only consumers can be built on top
/// without depending on a custom limb-array representation.
/// </remarks>
public partial class Bls12_381G1 {
	/// <summary>Base field characteristic p. 381 bits.</summary>
	public static readonly BigInteger Q = new BigInteger("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab", 16);

	/// <summary>G1 prime-order subgroup order r. 255 bits.</summary>
	public static readonly BigInteger Order = new BigInteger("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16);

	/// <summary>G1 cofactor h.</summary>
	public static readonly BigInteger Cofactor = new BigInteger("396c8c005555e1568c00aaab0000aaab", 16);

	/// <summary>Curve equation coefficient b in <c>y^2 = x^3 + b</c>; a is 0.</summary>
	private static readonly BigInteger B = BigInteger.ValueOf(4);

	/// <summary>
	/// Effective cofactor for hash-to-curve (RFC 9380 sec. 8.8.1):
	/// <c>h_eff = 1 - x</c> where <c>x = -0xd201000000010000</c> is the
	/// BLS12-381 trace parameter, so <c>h_eff = 0xd201000000010001</c>.
	/// Multiplying any point on E(Fp) by h_eff lands in the prime-order
	/// subgroup; this is faster than the full cofactor multiplication and is
	/// the form mandated by the hash-to-curve suite.
	/// </summary>
	public static readonly BigInteger HEff = new BigInteger("d201000000010001", 16);

	/// <summary>Generator x-coordinate.</summary>
	private static readonly BigInteger GX = new BigInteger("17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", 16);

	/// <summary>Generator y-coordinate.</summary>
	private static readonly BigInteger GY = new BigInteger("08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1", 16);

	private Bls12_381G1() {
	}

	/// <returns>
	/// a fresh <see cref="ECCurve"/> instance for BLS12-381 G1
	/// (<c>y^2 = x^3 + 4</c> over Fp). Each call returns an independent
	/// curve; consumers that build derived structures (auxiliary isogeny
	/// curves, lookup tables, etc.) should reuse one instance.
	/// </returns>
	public static ECCurve CreateCurve() {
		return new FpCurve(Q, BigInteger.ZERO, B, Order, Cofactor);
	}

	/// <returns>
	/// true iff <c>curve</c> carries exactly the canonical BLS12-381 G1
	/// field, curve equation, order, and cofactor. A point's own curve object is
	/// caller-suppliable data (e.g. via <see cref="ECCurve.CreatePoint"/>) and so
	/// cannot itself be trusted to name the right curve - callers relying on a
	/// point being on G1 (subgroup checks in particular, which trust a
	/// cofactor of 1 on the point's own curve) must check this first.
	/// </returns>
	public static bool IsCanonicalCurve(ECCurve curve) {
		return curve != null && Q.Equals(curve.Field.Characteristic) && BigInteger.ZERO.Equals(curve.A.ToBigInteger()) && B.Equals(curve.B.ToBigInteger()) && Order.Equals(curve.Order) && Cofactor.Equals(curve.Cofactor);
	}

	/// <returns>
	/// the standard generator G1 of the prime-order subgroup, on the
	/// given curve instance (must be an instance returned by
	/// <see cref="Bls12_381G1.CreateCurve"/>).
	/// </returns>
	public static ECPoint GetGenerator(ECCurve curve) {
		return curve.CreatePoint(GX, GY);
	}

	/// <returns>
	/// true iff the finite point <c>p</c> satisfies <c>y^2 = x^3 + 4</c>
	/// over Fp. Only the curve equation: no curve-identity or subgroup check.
	/// </returns>
	internal static bool IsOnCurve(ECPoint p) {
		ECPoint n = p.Normalize();
		BigInteger x = n.AffineXCoord.ToBigInteger();
		BigInteger y = n.AffineYCoord.ToBigInteger();
		return y.Multiply(y).Mod(Q).Equals(x.Multiply(x).Multiply(x).Add(B).Mod(Q));
	}

	/// <summary>
	/// Constant-time scalar multiplication on G1, suitable for secret
	/// scalars (e.g. <c>sk * G1_gen</c> in <c>skToPk</c>).
	/// </summary>
	/// <remarks>
	/// On the canonical curve (see <see cref="Bls12_381G1.IsCanonicalCurve"/>) this is a
	/// fixed-iteration "double, add, select" ladder over the low 256 bits of
	/// the scalar, as for the points outside G2 in
	/// <see cref="Bls12_381G2Point.ConstantTimeMultiply"/>, whose notes apply: the
	/// field arithmetic is the constant-time <see cref="Fp"/>, the addition and
	/// doubling are the complete formulas of Renes, Costello and Batina (no
	/// exceptional cases on E(Fp), whose order is odd), and the sum or the
	/// double is kept by a masked select. On any other curve object it falls
	/// back to the same ladder on the curve's own <see cref="ECPoint"/> arithmetic,
	/// which is not constant time.
	/// </remarks>
	public static ECPoint ConstantTimeMultiply(ECPoint p, BigInteger scalar) {
		if (scalar == null) {
			throw new System.ArgumentException("scalar must not be null");
		}
		if (scalar.Signum() < 0) {
			return ConstantTimeMultiply(p.Negate(), scalar.Negate());
		}
		if (p.IsInfinity) {
			return p.Curve.Infinity;
		}
		if (IsCanonicalCurve(p.Curve)) {
			int[] k = Bls12_381Scalar.Low256(scalar);
			try {
				return ConstantTimeMultiplyFp(p, k);
			}
			finally {
				Arrays.Fill(k, 0);
			}
		}
		return GenericLadder(p, scalar);
	}

	/// <summary>
	/// Constant-time scalar multiplication on G1 by the unsigned big-endian
	/// scalar of at most 32 bytes, such as
	/// <c>BLSPrivateKeyParameters.getEncoded()</c>: as
	/// <see cref="Bls12_381G1.ConstantTimeMultiply"/>, but on the canonical
	/// curve the scalar is converted to fixed-width limbs directly, never held
	/// as a <c>BigInteger</c>.
	/// </summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the scalar is null or longer than 32 bytes.</remarks>
	public static ECPoint ConstantTimeMultiply(ECPoint p, byte[] scalar) {
		int[] k = Bls12_381Scalar.FromBytes(scalar);
		try {
			if (p.IsInfinity) {
				return p.Curve.Infinity;
			}
			if (IsCanonicalCurve(p.Curve)) {
				return ConstantTimeMultiplyFp(p, k);
			}
			return GenericLadder(p, new BigInteger(1, scalar));
		}
		finally {
			Arrays.Fill(k, 0);
		}
	}

	private static ECPoint GenericLadder(ECPoint p, BigInteger scalar) {
		int FIXED_BITS = 256;
		ECPoint r = p.Curve.Infinity;
		ECPoint[] options = new ECPoint[2];
		for (int i = FIXED_BITS - 1; i >= 0; --i) {
			r = r.Twice();
			ECPoint candidate = r.Add(p);
			options[0] = r;
			options[1] = candidate;
			int bit = scalar.TestBit(i) ? 1 : 0;
			r = options[bit];
		}
		return r.Normalize();
	}

	private const int S = Fp.SIZE;

	/// <summary>
	/// The ladder of <see cref="Bls12_381G1.ConstantTimeMultiply"/> on <see cref="Fp"/>, over all 256
	/// bits of k, given as limbs, points held as projective (X : Y : Z) in one
	/// array, X, Y and Z at 0, S and 2S.
	/// </summary>
	private static ECPoint ConstantTimeMultiplyFp(ECPoint p, int[] k) {
		ECPoint n = p.Normalize();
		int[] q = new int[3 * S];
		Fp.FromBigInteger(n.AffineXCoord.ToBigInteger(), q, 0);
		Fp.FromBigInteger(n.AffineYCoord.ToBigInteger(), q, S);
		JavaSystem.Arraycopy(Fp.ONE, 0, q, 2 * S, S);
		// the point at infinity, (0 : 1 : 0)
		int[] r = new int[3 * S];
		JavaSystem.Arraycopy(Fp.ONE, 0, r, S, S);
		int[] s = new int[3 * S];
		try {
			for (int i = 255; i >= 0; --i) {
				CompleteDouble(r, r);
				CompleteAdd(r, q, s);
				Nat.CMov(3 * S, (k[i >>> 5] >>> (i & 31)) & 1, (uint[])(object)(s), 0, (uint[])(object)(r), 0);
			}
			if (Fp.IsZero(r, 2 * S)) {
				return p.Curve.Infinity;
			}
			int[] zInv = new int[S];
			Fp.Inv(r, 2 * S, zInv, 0);
			Fp.Mul(r, 0, zInv, 0, r, 0);
			Fp.Mul(r, S, zInv, 0, r, S);
			return p.Curve.CreatePoint(Fp.ToBigInteger(r, 0), Fp.ToBigInteger(r, S));
		}
		finally {
			Arrays.Fill(r, 0);
			Arrays.Fill(s, 0);
		}
	}

	/// <summary>z = 12 z, that is 3b for b = 4.</summary>
	private static void MulB3(int[] z) {
		int[] t4 = new int[S];
		Fp.Add(z, 0, z, 0, t4, 0);
		Fp.Add(t4, 0, t4, 0, t4, 0);
		Fp.Add(t4, 0, t4, 0, z, 0);
		Fp.Add(z, 0, t4, 0, z, 0);
	}

	/// <summary>
	/// z = p + q, complete addition in homogeneous projective coordinates for
	/// a = 0: Algorithm 7 of Renes, Costello and Batina, "Complete addition
	/// formulas for prime order elliptic curves" (EUROCRYPT 2016). z may be p
	/// or q.
	/// </summary>
	private static void CompleteAdd(int[] p, int[] q, int[] z) {
		int[] t0 = new int[S];
		int[] t1 = new int[S];
		int[] t2 = new int[S];
		int[] t3 = new int[S];
		int[] t4 = new int[S];
		int[] x3 = new int[S];
		int[] y3 = new int[S];
		int[] z3 = new int[S];
		Fp.Mul(p, 0, q, 0, t0, 0);
		Fp.Mul(p, S, q, S, t1, 0);
		Fp.Mul(p, 2 * S, q, 2 * S, t2, 0);
		Fp.Add(p, 0, p, S, t3, 0);
		Fp.Add(q, 0, q, S, t4, 0);
		Fp.Mul(t3, 0, t4, 0, t3, 0);
		Fp.Add(t0, 0, t1, 0, t4, 0);
		Fp.Sub(t3, 0, t4, 0, t3, 0);
		Fp.Add(p, S, p, 2 * S, t4, 0);
		Fp.Add(q, S, q, 2 * S, x3, 0);
		Fp.Mul(t4, 0, x3, 0, t4, 0);
		Fp.Add(t1, 0, t2, 0, x3, 0);
		Fp.Sub(t4, 0, x3, 0, t4, 0);
		Fp.Add(p, 0, p, 2 * S, x3, 0);
		Fp.Add(q, 0, q, 2 * S, y3, 0);
		Fp.Mul(x3, 0, y3, 0, x3, 0);
		Fp.Add(t0, 0, t2, 0, y3, 0);
		Fp.Sub(x3, 0, y3, 0, y3, 0);
		Fp.Add(t0, 0, t0, 0, x3, 0);
		Fp.Add(x3, 0, t0, 0, t0, 0);
		MulB3(t2);
		Fp.Add(t1, 0, t2, 0, z3, 0);
		Fp.Sub(t1, 0, t2, 0, t1, 0);
		MulB3(y3);
		Fp.Mul(t4, 0, y3, 0, x3, 0);
		Fp.Mul(t3, 0, t1, 0, t2, 0);
		Fp.Sub(t2, 0, x3, 0, x3, 0);
		Fp.Mul(y3, 0, t0, 0, y3, 0);
		Fp.Mul(t1, 0, z3, 0, t1, 0);
		Fp.Add(t1, 0, y3, 0, y3, 0);
		Fp.Mul(t0, 0, t3, 0, t0, 0);
		Fp.Mul(z3, 0, t4, 0, z3, 0);
		Fp.Add(z3, 0, t0, 0, z3, 0);
		JavaSystem.Arraycopy(x3, 0, z, 0, S);
		JavaSystem.Arraycopy(y3, 0, z, S, S);
		JavaSystem.Arraycopy(z3, 0, z, 2 * S, S);
	}

	/// <summary>
	/// z = 2p, doubling in homogeneous projective coordinates for a = 0:
	/// Algorithm 9 of Renes, Costello and Batina. z may be p.
	/// </summary>
	private static void CompleteDouble(int[] p, int[] z) {
		int[] t0 = new int[S];
		int[] t1 = new int[S];
		int[] t2 = new int[S];
		int[] x3 = new int[S];
		int[] y3 = new int[S];
		int[] z3 = new int[S];
		Fp.Sqr(p, S, t0, 0);
		Fp.Add(t0, 0, t0, 0, z3, 0);
		Fp.Add(z3, 0, z3, 0, z3, 0);
		Fp.Add(z3, 0, z3, 0, z3, 0);
		Fp.Mul(p, S, p, 2 * S, t1, 0);
		Fp.Sqr(p, 2 * S, t2, 0);
		MulB3(t2);
		Fp.Mul(t2, 0, z3, 0, x3, 0);
		Fp.Add(t0, 0, t2, 0, y3, 0);
		Fp.Mul(t1, 0, z3, 0, z3, 0);
		Fp.Add(t2, 0, t2, 0, t1, 0);
		Fp.Add(t1, 0, t2, 0, t2, 0);
		Fp.Sub(t0, 0, t2, 0, t0, 0);
		Fp.Mul(t0, 0, y3, 0, y3, 0);
		Fp.Add(x3, 0, y3, 0, y3, 0);
		Fp.Mul(p, 0, p, S, t1, 0);
		Fp.Mul(t0, 0, t1, 0, x3, 0);
		Fp.Add(x3, 0, x3, 0, x3, 0);
		JavaSystem.Arraycopy(x3, 0, z, 0, S);
		JavaSystem.Arraycopy(y3, 0, z, S, S);
		JavaSystem.Arraycopy(z3, 0, z, 2 * S, S);
	}
}
