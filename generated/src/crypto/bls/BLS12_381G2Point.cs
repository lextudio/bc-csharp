namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// Affine point on the BLS12-381 G2 curve <c>E: y^2 = x^3 + 4*(1+I)</c> over
/// Fp^2.
/// </summary>
/// <remarks>
/// <para>
/// Points are held in affine coordinates. <see cref="Bls12_381G2Point.Add"/> and <see cref="Bls12_381G2Point.DoublePoint"/>
/// work affinely, one <see cref="Fp2Element.Inverse"/> each. <see cref="Bls12_381G2Point.Multiply"/> runs
/// in Jacobian coordinates (<c>x = X/Z^2</c>, <c>y = Y/Z^3</c>) with mixed
/// additions of affine points, and <see cref="Bls12_381G2Point.ConstantTimeMultiply"/> in
/// homogeneous projective coordinates (<c>x = X/Z</c>, <c>y = Y/Z</c>) with
/// complete formulas, so each needs a single inversion to return to affine
/// form at the end.
/// </para><para>
/// Two scalar-multiplication APIs are provided: <see cref="Bls12_381G2Point.Multiply"/> is the
/// variable-time double-and-add — fast for public scalars (cofactor
/// clearing, subgroup checks) but unsafe for secret scalars; and
/// <see cref="Bls12_381G2Point.ConstantTimeMultiply"/> has a fixed iteration pattern, for use with
/// secret scalars (e.g. <c>sk * H(msg)</c> in BLS sign).</para>
/// </remarks>
public sealed partial class Bls12_381G2Point {
	/// <summary>B coefficient: 4 * (1 + I).</summary>
	public static readonly Fp2Element B = Fp2Element.Of(4, 4);

	/// <summary>The point at infinity (identity element).</summary>
	public static readonly Bls12_381G2Point Infinity = new Bls12_381G2Point(null, null, true);

	private readonly Fp2Element x;

	private readonly Fp2Element y;

	private readonly bool infinity;

	private Bls12_381G2Point(Fp2Element x, Fp2Element y, bool infinity) {
		this.x = x;
		this.y = y;
		this.infinity = infinity;
	}

	/// <summary>
	/// Constructs a G2 point from affine coordinates and verifies that
	/// <c>(x, y)</c> satisfies the curve equation <c>y^2 = x^3 + 4*(1+I)</c>.
	/// </summary>
	public static Bls12_381G2Point Of(Fp2Element x, Fp2Element y) {
		Fp2Element lhs = y.Square();
		Fp2Element rhs = x.Square().Mul(x).Add(B);
		if (!lhs.Equals(rhs)) {
			throw new System.ArgumentException("point not on BLS12-381 G2 curve E");
		}
		return new Bls12_381G2Point(x, y, false);
	}

	/// <summary>
	/// Skips the curve-equation check. Used by callers that have already
	/// verified the point is on the curve (e.g. immediately after iso_3
	/// evaluation in hash-to-curve).
	/// </summary>
	internal static Bls12_381G2Point OfUnchecked(Fp2Element x, Fp2Element y) {
		return new Bls12_381G2Point(x, y, false);
	}

	public bool IsInfinity {
		get {
			return infinity;
		}
	}

	public Fp2Element X() {
		return x;
	}

	public Fp2Element Y() {
		return y;
	}

	public Bls12_381G2Point Negate() {
		return infinity ? this : new Bls12_381G2Point(x, y.Neg(), false);
	}

	public Bls12_381G2Point Add(Bls12_381G2Point other) {
		if (infinity) {
			return other;
		}
		if (other.infinity) {
			return this;
		}
		if (x.Equals(other.x)) {
			if (y.Equals(other.y)) {
				return DoublePoint();
			}
			// y == -other.y => P + (-P) = O
			return Infinity;
		}
		// slope = (y2 - y1) / (x2 - x1)
		Fp2Element slope = other.y.Sub(y).Mul(other.x.Sub(x).Inverse());
		Fp2Element x3 = slope.Square().Sub(x).Sub(other.x);
		Fp2Element y3 = slope.Mul(x.Sub(x3)).Sub(y);
		return new Bls12_381G2Point(x3, y3, false);
	}

	public Bls12_381G2Point DoublePoint() {
		if (infinity || y.IsZero) {
			return Infinity;
		}
		// slope = (3*x^2) / (2*y)  (curve has A = 0)
		Fp2Element xSquared = x.Square();
		Fp2Element threeXSquared = xSquared.Add(xSquared).Add(xSquared);
		Fp2Element twoY = y.Add(y);
		Fp2Element slope = threeXSquared.Mul(twoY.Inverse());
		Fp2Element x3 = slope.Square().Sub(x.Add(x));
		Fp2Element y3 = slope.Mul(x.Sub(x3)).Sub(y);
		return new Bls12_381G2Point(x3, y3, false);
	}

	/// <summary>
	/// Constant-time scalar multiplication, suitable for secret scalars
	/// (e.g. <c>sk * H(msg)</c> in BLS sign).
	/// </summary>
	/// <remarks>
	/// <para>
	/// Points in G2 (the usual case, checked with
	/// <see cref="Bls12_381SubgroupCheck.IsInG2Subgroup"/>, which looks only at the
	/// public point) use the GLS method, with four 64-bit digits and the
	/// endomorphism &amp;psi; (64 doublings and 64 additions). Other points use a
	/// fixed-iteration "double, add, select" ladder over the low 256 bits of
	/// the scalar.
	/// </para><para>
	/// Both run the same instructions whatever the scalar: the scalar is taken
	/// as fixed-width limbs, reduced mod r and split into its GLS digits by
	/// masked subtractions (<see cref="Bls12_381Scalar"/>); every step makes the same
	/// point operations, with the complete addition and doubling formulas of
	/// Renes, Costello and Batina, which have no exceptional cases for the
	/// point at infinity or equal inputs on a curve of odd order, as this one
	/// is; a table entry is read by a scan of every entry under a mask, and the
	/// ladder keeps the sum or the double by a masked select. The field
	/// arithmetic is constant time (<see cref="Fp"/>). What remains is the
	/// conversion of the scalar from a <c>BigInteger</c>, whose own
	/// representation follows its magnitude, and the JVM itself, whose cache,
	/// GC and JIT behaviour pure Java cannot fully control: not a substitute
	/// for a constant-time native implementation against a co-located
	/// adversary with cache-line resolution.</para>
	/// </remarks>
	public Bls12_381G2Point ConstantTimeMultiply(BigInteger scalar) {
		if (scalar == null) {
			throw new System.ArgumentException("scalar must not be null");
		}
		if (scalar.Signum() < 0) {
			return Negate().ConstantTimeMultiply(scalar.Negate());
		}
		if (infinity) {
			return Infinity;
		}
		if (Bls12_381SubgroupCheck.IsInG2Subgroup(this)) {
			return ConstantTimeMultiplyInG2(scalar);
		}
		int[] k = Bls12_381Scalar.Low256(scalar);
		try {
			return Ladder(k);
		}
		finally {
			Arrays.Fill(k, 0);
		}
	}

	/// <summary>
	/// Constant-time scalar multiplication by the unsigned big-endian scalar of
	/// at most 32 bytes, such as <c>BLSPrivateKeyParameters.getEncoded()</c>:
	/// as <see cref="Bls12_381G2Point.ConstantTimeMultiply"/>, but the scalar is converted
	/// to fixed-width limbs directly, never held as a <c>BigInteger</c>.
	/// </summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the scalar is null or longer than 32 bytes.</remarks>
	public Bls12_381G2Point ConstantTimeMultiply(byte[] scalar) {
		int[] k = Bls12_381Scalar.FromBytes(scalar);
		try {
			if (infinity) {
				return Infinity;
			}
			if (Bls12_381SubgroupCheck.IsInG2Subgroup(this)) {
				int[] kr = Bls12_381Scalar.ModOrder(k);
				try {
					return ConstantTimeMultiplyInG2(kr);
				}
				finally {
					Arrays.Fill(kr, 0);
				}
			}
			return Ladder(k);
		}
		finally {
			Arrays.Fill(k, 0);
		}
	}

	/// <summary>
	/// [k] P, for k as limbs, by a fixed-iteration "double, add, select" ladder
	/// over all 256 bits.
	/// </summary>
	private Bls12_381G2Point Ladder(int[] k) {
		Fp2Element[] q = new Fp2Element[] { x, y, Fp2Element.One };
		Fp2Element[] r = PROJECTIVE_INFINITY;
		for (int i = 255; i >= 0; --i) {
			r = CompleteDouble(r);
			Fp2Element[] s = CompleteAdd(r, q);
			int bit = (k[i >>> 5] >>> (i & 31)) & 1;
			r = new Fp2Element[] { Fp2Element.Select(bit, s[0], r[0]), Fp2Element.Select(bit, s[1], r[1]), Fp2Element.Select(bit, s[2], r[2]) };
		}
		return FromProjective(r);
	}

	/// <summary>
	/// Constant-time scalar multiplication for a point known to be in G2, by
	/// the GLS method: &amp;psi; acts on G2 as multiplication by the BLS parameter
	/// x = -|x|, and r = x^4 - x^2 + 1 &lt; |x|^4, so <c>k mod r</c> has four
	/// base-|x| digits below 2^64 and
	/// <c>[k] P = [k0] P - [k1] ψ(P) + [k2] ψ²(P) - [k3] ψ³(P)</c>. The four
	/// multiplications share 64 doublings, and each step adds one of the 16
	/// subset sums of the four base points from a table, the point at infinity
	/// among them, read by a masked scan of all of them: 64 doublings and 64
	/// additions instead of 256 of each. The notes on
	/// <see cref="Bls12_381G2Point.ConstantTimeMultiply"/> apply here too.
	/// </summary>
	/// <remarks>
	/// The result is wrong for a point outside G2; callers must know the point
	/// is in G2, as hash-to-curve output is.
	/// </remarks>
	internal Bls12_381G2Point ConstantTimeMultiplyInG2(BigInteger scalar) {
		int[] k = Bls12_381Scalar.ModOrder(scalar);
		try {
			return ConstantTimeMultiplyInG2(k);
		}
		finally {
			Arrays.Fill(k, 0);
		}
	}

	/// <summary>
	/// <c>constantTimeMultiplyInG2(BigInteger)</c> for a scalar given as
	/// limbs, already reduced mod r.
	/// </summary>
	internal Bls12_381G2Point ConstantTimeMultiplyInG2(int[] k) {
		if (infinity) {
			return Infinity;
		}
		long[] d = Bls12_381Scalar.GlsDigits(k);
		try {
			// Base points (-1)^i psi^i(P), since |x|^i = (-1)^i x^i.
			Bls12_381G2Point[] @base = new Bls12_381G2Point[4];
			@base[0] = this;
			Bls12_381G2Point psi = this;
			for (int i = 1; i < 4; ++i) {
				psi = Bls12_381SubgroupCheck.PsiG2(psi);
				@base[i] = (i & 1) != 0 ? psi.Negate() : psi;
			}
			// (tx, ty, tz)[b] = sum of base[i] over the bits i of b, projective; entry 0 is infinity.
			Fp2Element[] tx = new Fp2Element[16];
			Fp2Element[] ty = new Fp2Element[16];
			Fp2Element[] tz = new Fp2Element[16];
			tx[0] = PROJECTIVE_INFINITY[0];
			ty[0] = PROJECTIVE_INFINITY[1];
			tz[0] = PROJECTIVE_INFINITY[2];
			for (int b = 1; b < 16; ++b) {
				int low = b & -b;
				int i = low == 1 ? 0 : low == 2 ? 1 : low == 4 ? 2 : 3;
				Fp2Element[] e = CompleteAdd(new Fp2Element[] { tx[b ^ low], ty[b ^ low], tz[b ^ low] }, new Fp2Element[] { @base[i].x, @base[i].y, Fp2Element.One });
				tx[b] = e[0];
				ty[b] = e[1];
				tz[b] = e[2];
			}
			Fp2Element[] r = PROJECTIVE_INFINITY;
			for (int bit = 63; bit >= 0; --bit) {
				r = CompleteDouble(r);
				int idx = (int)((d[0] >>> bit) & 1) | (int)((d[1] >>> bit) & 1) << 1 | (int)((d[2] >>> bit) & 1) << 2 | (int)((d[3] >>> bit) & 1) << 3;
				r = CompleteAdd(r, new Fp2Element[] { Fp2Element.Lookup(tx, idx), Fp2Element.Lookup(ty, idx), Fp2Element.Lookup(tz, idx) });
			}
			return FromProjective(r);
		}
		finally {
			Arrays.Fill((ulong[])(object)(d), unchecked((ulong)(0L)));
		}
	}

	/// <summary>
	/// Variable-time double-and-add scalar multiplication. Suitable for
	/// non-secret scalars (e.g. cofactor clearing); not safe for secret
	/// scalar use — see <see cref="Bls12_381G2Point.ConstantTimeMultiply"/>.
	/// </summary>
	public Bls12_381G2Point Multiply(BigInteger scalar) {
		if (scalar.Signum() == 0 || infinity) {
			return Infinity;
		}
		if (scalar.Signum() < 0) {
			return Negate().Multiply(scalar.Negate());
		}
		Fp2Element[] r = JACOBIAN_INFINITY;
		for (int i = scalar.BitLength() - 1; i >= 0; --i) {
			r = JacobianDouble(r);
			if (scalar.TestBit(i)) {
				r = JacobianAddAffine(r, x, y);
			}
		}
		return FromJacobian(r);
	}

	/// <summary>|x| for the BLS parameter x = -0xd201000000010000; &amp;psi; acts on G2 as [x].</summary>
	private static readonly BigInteger ABS_X = new BigInteger("d201000000010000", 16);

	/// <summary>The point at infinity in Jacobian coordinates (any point with Z = 0).</summary>
	private static readonly Fp2Element[] JACOBIAN_INFINITY = new Fp2Element[] { Fp2Element.One, Fp2Element.One, Fp2Element.Zero };

	/// <summary>
	/// Jacobian doubling for a = 0 (dbl-2009-l, Explicit-Formulas Database):
	/// 2M + 5S. Z = 0 (infinity) and Y = 0 (order 2) both give Z3 = 0, so
	/// neither needs a branch.
	/// </summary>
	private static Fp2Element[] JacobianDouble(Fp2Element[] p) {
		Fp2Element x1 = p[0];
		Fp2Element y1 = p[1];
		Fp2Element z1 = p[2];
		Fp2Element a = x1.Square();
		Fp2Element b = y1.Square();
		Fp2Element c = b.Square();
		Fp2Element t = x1.Add(b).Square().Sub(a).Sub(c);
		Fp2Element d = t.Add(t);
		Fp2Element e = a.Add(a).Add(a);
		Fp2Element f = e.Square();
		Fp2Element x3 = f.Sub(d.Add(d));
		Fp2Element c8 = c.Add(c);
		c8 = c8.Add(c8);
		c8 = c8.Add(c8);
		Fp2Element y3 = e.Mul(d.Sub(x3)).Sub(c8);
		Fp2Element yz = y1.Mul(z1);
		Fp2Element z3 = yz.Add(yz);
		return new Fp2Element[] { x3, y3, z3 };
	}

	/// <summary>
	/// Mixed addition of a Jacobian point and an affine point (madd-2007-bl,
	/// Explicit-Formulas Database): 7M + 4S. Handles <c>p</c> at infinity
	/// and the doubling and inverse cases, which the formula does not.
	/// </summary>
	private static Fp2Element[] JacobianAddAffine(Fp2Element[] p, Fp2Element x2, Fp2Element y2) {
		Fp2Element x1 = p[0];
		Fp2Element y1 = p[1];
		Fp2Element z1 = p[2];
		if (z1.IsZero) {
			return new Fp2Element[] { x2, y2, Fp2Element.One };
		}
		Fp2Element z1z1 = z1.Square();
		Fp2Element u2 = x2.Mul(z1z1);
		Fp2Element s2 = y2.Mul(z1).Mul(z1z1);
		Fp2Element h = u2.Sub(x1);
		Fp2Element sy = s2.Sub(y1);
		if (h.IsZero) {
			// Same x: P + P is a doubling, P + (-P) is infinity.
			return sy.IsZero ? JacobianDouble(p) : JACOBIAN_INFINITY;
		}
		Fp2Element hh = h.Square();
		Fp2Element i = hh.Add(hh);
		i = i.Add(i);
		Fp2Element j = h.Mul(i);
		Fp2Element r = sy.Add(sy);
		Fp2Element v = x1.Mul(i);
		Fp2Element x3 = r.Square().Sub(j).Sub(v.Add(v));
		Fp2Element y1j = y1.Mul(j);
		Fp2Element y3 = r.Mul(v.Sub(x3)).Sub(y1j.Add(y1j));
		Fp2Element z3 = z1.Add(h).Square().Sub(z1z1).Sub(hh);
		return new Fp2Element[] { x3, y3, z3 };
	}

	/// <summary>Converts Jacobian <c>(X, Y, Z)</c> to the affine point <c>(X/Z^2, Y/Z^3)</c>.</summary>
	private static Bls12_381G2Point FromJacobian(Fp2Element[] p) {
		if (p[2].IsZero) {
			return Infinity;
		}
		Fp2Element zInv = p[2].Inverse();
		Fp2Element zInv2 = zInv.Square();
		return new Bls12_381G2Point(p[0].Mul(zInv2), p[1].Mul(zInv2).Mul(zInv), false);
	}

	/// <summary>The point at infinity in homogeneous projective coordinates.</summary>
	private static readonly Fp2Element[] PROJECTIVE_INFINITY = new Fp2Element[] { Fp2Element.Zero, Fp2Element.One, Fp2Element.Zero };

	/// <summary>a * 3b' for b' = 4(1 + I): 12 a (1 + I).</summary>
	private static Fp2Element MulB3(Fp2Element a) {
		Fp2Element t = a.MulByNonResidue();
		Fp2Element t4 = t.Add(t);
		t4 = t4.Add(t4);
		Fp2Element t8 = t4.Add(t4);
		return t8.Add(t4);
	}

	/// <summary>
	/// Complete addition in homogeneous projective coordinates for a = 0:
	/// Algorithm 7 of Renes, Costello and Batina, "Complete addition formulas
	/// for prime order elliptic curves" (EUROCRYPT 2016), 12M. Correct for every
	/// pair of inputs, the point at infinity and equal points included, on a
	/// curve with no point of order 2, which E'(Fp^2) has not (its order is
	/// odd).
	/// </summary>
	private static Fp2Element[] CompleteAdd(Fp2Element[] p, Fp2Element[] q) {
		Fp2Element x1 = p[0];
		Fp2Element y1 = p[1];
		Fp2Element z1 = p[2];
		Fp2Element x2 = q[0];
		Fp2Element y2 = q[1];
		Fp2Element z2 = q[2];
		Fp2Element t0 = x1.Mul(x2);
		Fp2Element t1 = y1.Mul(y2);
		Fp2Element t2 = z1.Mul(z2);
		Fp2Element t3 = x1.Add(y1).Mul(x2.Add(y2)).Sub(t0.Add(t1));
		Fp2Element t4 = y1.Add(z1).Mul(y2.Add(z2)).Sub(t1.Add(t2));
		Fp2Element y3 = x1.Add(z1).Mul(x2.Add(z2)).Sub(t0.Add(t2));
		t0 = t0.Add(t0).Add(t0);
		t2 = MulB3(t2);
		Fp2Element z3 = t1.Add(t2);
		t1 = t1.Sub(t2);
		y3 = MulB3(y3);
		Fp2Element x3 = t3.Mul(t1).Sub(t4.Mul(y3));
		y3 = t1.Mul(z3).Add(y3.Mul(t0));
		z3 = z3.Mul(t4).Add(t0.Mul(t3));
		return new Fp2Element[] { x3, y3, z3 };
	}

	/// <summary>
	/// Doubling in homogeneous projective coordinates for a = 0: Algorithm 9 of
	/// Renes, Costello and Batina, 6M + 2S; the point at infinity doubles to
	/// itself.
	/// </summary>
	private static Fp2Element[] CompleteDouble(Fp2Element[] p) {
		Fp2Element x = p[0];
		Fp2Element y = p[1];
		Fp2Element z = p[2];
		Fp2Element t0 = y.Square();
		Fp2Element z3 = t0.Add(t0);
		z3 = z3.Add(z3);
		z3 = z3.Add(z3);
		Fp2Element t1 = y.Mul(z);
		Fp2Element t2 = MulB3(z.Square());
		Fp2Element x3 = t2.Mul(z3);
		Fp2Element y3 = t0.Add(t2);
		z3 = t1.Mul(z3);
		t2 = t2.Add(t2).Add(t2);
		t0 = t0.Sub(t2);
		y3 = x3.Add(t0.Mul(y3));
		x3 = t0.Mul(x.Mul(y));
		x3 = x3.Add(x3);
		return new Fp2Element[] { x3, y3, z3 };
	}

	/// <summary>Converts projective <c>(X : Y : Z)</c> to the affine point <c>(X/Z, Y/Z)</c>.</summary>
	private static Bls12_381G2Point FromProjective(Fp2Element[] p) {
		if (p[2].IsZero) {
			return Infinity;
		}
		Fp2Element zInv = p[2].Inverse();
		return new Bls12_381G2Point(p[0].Mul(zInv), p[1].Mul(zInv), false);
	}

	public override bool Equals(object other) {
		if (!(other is Bls12_381G2Point)) {
			return false;
		}
		Bls12_381G2Point o = (Bls12_381G2Point)other;
		if (infinity || o.infinity) {
			return infinity == o.infinity;
		}
		return x.Equals(o.x) && y.Equals(o.y);
	}

	public override int GetHashCode() {
		if (infinity) {
			return 0;
		}
		return x.GetHashCode() * 31 + y.GetHashCode();
	}

	public override string ToString() {
		if (infinity) {
			return "G2(infinity)";
		}
		return "G2(" + x + ", " + y + ")";
	}
}
