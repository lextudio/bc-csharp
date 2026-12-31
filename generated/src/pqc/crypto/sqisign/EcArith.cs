namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/// <summary>
/// x-only arithmetic on Montgomery curves over the field of one parameter set: port of <c>src/ec/ref/lvlx/ec.c</c>.
/// </summary>
/// <remarks>
/// <para>
/// Each method follows its C function step for step. That matters beyond the values: the projective coordinates a
/// method returns feed square roots and normalisations further on, so the representative, not only the point, has
/// to agree with C. Outputs may alias inputs exactly where the C function allows it.
/// </para>
/// <para>
/// The C predicates return masks; the ones here return <c>boolean</c>, because every caller tests them as booleans
/// (<c>ec_is_equal</c> even returns 1 rather than a mask when both points are finite and equal). They combine the
/// masks as C does, without short-circuiting, and test the result once.
/// </para>
/// <para>
/// As in C, the arithmetic runs in time independent of secret values: the scalars of <c>mul</c>,
/// <c>biscalarMul</c> and <c>ladder3pt</c> are read as limb arrays over a number of bits fixed by the caller, and
/// every choice that depends on their bits is a masked selection or swap. The branches that remain test what C treats
/// as public: whether a curve is normalised or has A = 0, and whether the input points let the formulas apply. The
/// exception is the conversion of the <c>BigInteger</c> scalars of <c>mul</c> and <c>biscalarMul</c> to limb
/// arrays, which C's callers do before the call and which takes time that depends on their size.
/// <c>biscalarMulVerif</c> is variable time, as in C, and only takes public input.
/// </para>
/// </remarks>
internal sealed partial class EcArith {
	private readonly Fp2Field gf;

	/// <summary><c>NWORDS_ORDER * RADIX</c>: the bits <c>ladder3pt</c> runs over, as C's 64-bit build does.</summary>
	private readonly int orderBits;

	internal EcArith(Fp2Field gf, int orderBits) {
		this.gf = gf;
		this.orderBits = orderBits;
	}

	/// <summary>
	/// The low <c>bits</c> bits of k, the two's complement ones for a negative k, as little-endian 32-bit limbs: what
	/// the C callers pass after <c>ibz_to_digit_array</c>. Like that conversion this is not constant time; the ladders
	/// that read the limbs are.
	/// </summary>
	internal static int[] ScalarLimbs(BigInteger k, int bits) {
		int[] s = new int[(bits + 31) >>> 5];
		BigInteger t = LowBits(k, bits);
		for (int i = 0; i < s.Length; i++) {
			s[i] = t.IntValue();
			t = t.ShiftRight(32);
		}
		return s;
	}

	/// <summary>Bit i of the limbs s.</summary>
	private static int Bit(int[] s, int i) {
		return (s[i >>> 5] >>> (i & 31)) & 1;
	}

	/// <summary>a and b swapped when mask is all ones.</summary>
	private static void CswapLimbs(int[] a, int[] b, int mask) {
		for (int i = 0; i < a.Length; i++) {
			int t = mask & (a[i] ^ b[i]);
			a[i] ^= t;
			b[i] ^= t;
		}
	}

	/// <summary>s &gt;&gt; 1, in place.</summary>
	private static void ShiftRightOne(int[] s) {
		for (int i = 0; i < s.Length - 1; i++) {
			s[i] = (s[i] >>> 1) | (s[i + 1] << 31);
		}
		s[s.Length - 1] >>>= 1;
	}

	/// <summary>(s - 1) mod 2^bits.</summary>
	private static int[] MinusOne(int[] s, int bits) {
		int[] r = new int[s.Length];
		long borrow = -1;
		for (int i = 0; i < s.Length; i++) {
			borrow += s[i] & 0xFFFFFFFFL;
			r[i] = (int)borrow;
			borrow >>= 32;
		}
		if ((bits & 31) != 0) {
			r[r.Length - 1] &= (1 << (bits & 31)) - 1;
		}
		return r;
	}

	/// <summary>select_point: Q = P1 if option == 0, Q = P2 if option is all ones.</summary>
	private void SelectPoint(EcPoint Q, EcPoint P1, EcPoint P2, int option) {
		gf.Fp2Select(Q.x, P1.x, P2.x, option);
		gf.Fp2Select(Q.z, P1.z, P2.z, option);
	}

	private static void SwapPoints(EcPoint P, EcPoint Q) {
		EcPoint temp = EcPoint.CopyOf(P);
		EcPoint.Copy(P, Q);
		EcPoint.Copy(Q, temp);
	}

	/// <summary>cswap_points: swaps P and Q if option is all ones.</summary>
	private void CswapPoints(EcPoint P, EcPoint Q, int option) {
		gf.Fp2Cswap(P.x, Q.x, option);
		gf.Fp2Cswap(P.z, Q.z, option);
	}

	/// <summary><c>ec_normalize_point</c>: (X : Z) -&gt; (X/Z : 1).</summary>
	internal void NormalizePoint(EcPoint P) {
		gf.Fp2Inv(P.z);
		gf.Fp2Mul(P.x, P.x, P.z);
		gf.Fp2SetOne(P.z);
	}

	/// <summary><c>ec_normalize_curve</c>: (A : C) -&gt; (A/C : 1).</summary>
	internal void NormalizeCurve(EcCurve E) {
		gf.Fp2Inv(E.C);
		gf.Fp2Mul(E.A, E.A, E.C);
		gf.Fp2SetOne(E.C);
	}

	/// <summary>
	/// <c>ec_curve_normalize_A24</c>: computes A24 = ((A + 2C) / 4C : 1) unless it is already there.
	/// </summary>
	internal void CurveNormalizeA24(EcCurve E) {
		if (!E.isA24ComputedAndNormalized) {
			// A24 = (A + 2C : 4C)
			gf.Fp2Add(E.A24.z, E.C, E.C);
			gf.Fp2Add(E.A24.x, E.A, E.A24.z);
			gf.Fp2Add(E.A24.z, E.A24.z, E.A24.z);
			NormalizePoint(E.A24);
			E.isA24ComputedAndNormalized = true;
		}
	}

	/// <summary>
	/// <c>ec_normalize_curve_and_A24</c>: (A : C) -&gt; (A/C : 1), then A24 = ((A + 2) / 4 : 1) unless already there.
	/// </summary>
	internal void NormalizeCurveAndA24(EcCurve E) {
		if (gf.Fp2IsOne(E.C) == 0) {
			NormalizeCurve(E);
		}
		if (!E.isA24ComputedAndNormalized) {
			gf.Fp2AddOne(E.A24.x, E.A);
			gf.Fp2AddOne(E.A24.x, E.A24.x);
			gf.FpCopy(E.A24.x.im, E.A.im);
			gf.Fp2Half(E.A24.x, E.A24.x);
			gf.Fp2Half(E.A24.x, E.A24.x);
			gf.Fp2SetOne(E.A24.z);
			E.isA24ComputedAndNormalized = true;
		}
	}

	/// <summary><c>ec_is_zero</c>: whether P is the point at infinity.</summary>
	internal bool IsZero(EcPoint P) {
		return gf.Fp2IsZero(P.z) != 0;
	}

	/// <summary><c>ec_has_zero_coordinate</c>.</summary>
	internal bool HasZeroCoordinate(EcPoint P) {
		return (gf.Fp2IsZero(P.x) | gf.Fp2IsZero(P.z)) != 0;
	}

	/// <summary><c>ec_is_equal</c>: equality of points in (X : Z) coordinates.</summary>
	internal bool IsEqual(EcPoint P, EcPoint Q) {
		int lZero = gf.Fp2IsZero(P.z);
		int rZero = gf.Fp2IsZero(Q.z);
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		gf.Fp2Mul(t0, P.x, Q.z);
		gf.Fp2Mul(t1, P.z, Q.x);
		int lrEqual = gf.Fp2IsEqual(t0, t1);
		return ((lZero & rZero) | (~lZero & ~rZero & lrEqual)) != 0;
	}

	/// <summary><c>ec_is_two_torsion</c>: whether P is a point of order exactly 2.</summary>
	internal bool IsTwoTorsion(EcPoint P, EcCurve E) {
		if (IsZero(P)) {
			return false;
		}
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		gf.Fp2Add(t0, P.x, P.z);
		gf.Fp2Sqr(t0, t0);
		gf.Fp2Sub(t1, P.x, P.z);
		gf.Fp2Sqr(t1, t1);
		gf.Fp2Sub(t2, t0, t1);
		gf.Fp2Add(t1, t0, t1);
		gf.Fp2Mul(t2, t2, E.A);
		gf.Fp2Mul(t1, t1, E.C);
		gf.Fp2Add(t1, t1, t1);
		gf.Fp2Add(t0, t1, t2);
		// 4 (C X^2 + C Z^2 + A X Z)
		// two torsion if x or x^2 + Ax + 1 is zero
		return (gf.Fp2IsZero(P.x) | gf.Fp2IsZero(t0)) != 0;
	}

	/// <summary><c>ec_is_four_torsion</c>: whether [2]P has order exactly 2, using the A24 held by E.</summary>
	internal bool IsFourTorsion(EcPoint P, EcCurve E) {
		EcPoint test = new EcPoint(gf);
		XDBL_A24(test, P, E.A24, E.isA24ComputedAndNormalized);
		return IsTwoTorsion(test, E);
	}

	/// <summary>
	/// <c>ec_curve_verify_A</c>: whether A != 2 and A != -2, so that y^2 = x^3 + Ax^2 + x is not singular.
	/// </summary>
	internal bool CurveVerifyA(Fp2 A) {
		Fp2 t = new Fp2();
		gf.Fp2SetOne(t);
		gf.FpAdd(t.re, t.re, t.re);
		// t = 2
		if (gf.Fp2IsEqual(A, t) != 0) {
			return false;
		}
		gf.FpNeg(t.re, t.re);
		// t = -2
		return gf.Fp2IsEqual(A, t) == 0;
	}

	/// <summary>
	/// <c>ec_curve_init_from_A</c>: E = (A : 1) with A24 not computed; returns <c>curveVerifyA(Fp2)</c>.
	/// </summary>
	internal bool CurveInitFromA(EcCurve E, Fp2 A) {
		EcCurve.Copy(E, new EcCurve(gf));
		gf.Fp2Copy(E.A, A);
		return CurveVerifyA(A);
	}

	/// <summary><c>ec_xDBL_E0</c>: Q = [2]P on E0 : y^2 = x^3 + x.</summary>
	internal void XDBL_E0(EcPoint Q, EcPoint P) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		gf.Fp2Add(t0, P.x, P.z);
		gf.Fp2Sqr(t0, t0);
		gf.Fp2Sub(t1, P.x, P.z);
		gf.Fp2Sqr(t1, t1);
		gf.Fp2Sub(t2, t0, t1);
		gf.Fp2Add(t1, t1, t1);
		gf.Fp2Mul(Q.x, t0, t1);
		gf.Fp2Add(Q.z, t1, t2);
		gf.Fp2Mul(Q.z, Q.z, t2);
	}

	/// <summary>
	/// <c>ec_xDBL</c>: Q = [2]P on the curve (A : C), given here as <c>a</c> and <c>c</c> (C passes the curve
	/// itself cast to a point, so that AC.x = A and AC.z = C).
	/// </summary>
	internal void XDBL(EcPoint Q, EcPoint P, Fp2 a, Fp2 c) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		Fp2 t3 = new Fp2();
		gf.Fp2Add(t0, P.x, P.z);
		gf.Fp2Sqr(t0, t0);
		gf.Fp2Sub(t1, P.x, P.z);
		gf.Fp2Sqr(t1, t1);
		gf.Fp2Sub(t2, t0, t1);
		gf.Fp2Add(t3, c, c);
		gf.Fp2Mul(t1, t1, t3);
		gf.Fp2Add(t1, t1, t1);
		gf.Fp2Mul(Q.x, t0, t1);
		gf.Fp2Add(t0, t3, a);
		gf.Fp2Mul(t0, t0, t2);
		gf.Fp2Add(t0, t0, t1);
		gf.Fp2Mul(Q.z, t0, t2);
	}

	/// <summary>
	/// <c>ec_xDBL_A24</c>: Q = [2]P given A24 = (A + 2C : 4C), or ((A + 2C) / 4C : 1) when <c>a24Normalized</c>
	/// (then A24.z is not read).
	/// </summary>
	internal void XDBL_A24(EcPoint Q, EcPoint P, EcPoint A24, bool a24Normalized) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		gf.Fp2Add(t0, P.x, P.z);
		gf.Fp2Sqr(t0, t0);
		gf.Fp2Sub(t1, P.x, P.z);
		gf.Fp2Sqr(t1, t1);
		gf.Fp2Sub(t2, t0, t1);
		if (!a24Normalized) {
			gf.Fp2Mul(t1, t1, A24.z);
		}
		gf.Fp2Mul(Q.x, t0, t1);
		gf.Fp2Mul(t0, t2, A24.x);
		gf.Fp2Add(t0, t0, t1);
		gf.Fp2Mul(Q.z, t0, t2);
	}

	/// <summary><c>ec_xADD</c>: R = P + Q given PQ = P - Q.</summary>
	internal void XADD(EcPoint R, EcPoint P, EcPoint Q, EcPoint PQ) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		Fp2 t3 = new Fp2();
		gf.Fp2Add(t0, P.x, P.z);
		gf.Fp2Sub(t1, P.x, P.z);
		gf.Fp2Add(t2, Q.x, Q.z);
		gf.Fp2Sub(t3, Q.x, Q.z);
		gf.Fp2Mul(t0, t0, t3);
		gf.Fp2Mul(t1, t1, t2);
		gf.Fp2Add(t2, t0, t1);
		gf.Fp2Sub(t3, t0, t1);
		gf.Fp2Sqr(t2, t2);
		gf.Fp2Sqr(t3, t3);
		gf.Fp2Mul(t2, PQ.z, t2);
		gf.Fp2Mul(R.z, PQ.x, t3);
		gf.Fp2Copy(R.x, t2);
	}

	/// <summary>
	/// <c>ec_xDBLADD</c>: R = [2]P and S = P + Q given PQ = P - Q. Only A24.x is read: A24 is meant to be
	/// ((A + 2C) / 4C : 1).
	/// </summary>
	internal void XDBLADD(EcPoint R, EcPoint S, EcPoint P, EcPoint Q, EcPoint PQ, EcPoint A24) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		gf.Fp2Add(t0, P.x, P.z);
		gf.Fp2Sub(t1, P.x, P.z);
		gf.Fp2Sqr(R.x, t0);
		gf.Fp2Sub(t2, Q.x, Q.z);
		gf.Fp2Add(S.x, Q.x, Q.z);
		gf.Fp2Mul(t0, t0, t2);
		gf.Fp2Sqr(R.z, t1);
		gf.Fp2Mul(t1, t1, S.x);
		gf.Fp2Sub(t2, R.x, R.z);
		gf.Fp2Mul(R.x, R.x, R.z);
		gf.Fp2Mul(S.x, A24.x, t2);
		gf.Fp2Sub(S.z, t0, t1);
		gf.Fp2Add(R.z, R.z, S.x);
		gf.Fp2Add(S.x, t0, t1);
		gf.Fp2Mul(R.z, R.z, t2);
		gf.Fp2Sqr(S.z, S.z);
		gf.Fp2Sqr(S.x, S.x);
		gf.Fp2Mul(S.z, S.z, PQ.x);
		gf.Fp2Mul(S.x, S.x, PQ.z);
	}

	/// <summary>
	/// xMUL, the Montgomery ladder: Q = [k]P over the low <c>kbits</c> bits of k. As in C, when the curve's A24 is
	/// not normalised the ladder uses A24 = (A + 2C : 4C) and <c>xDBLADD</c> reads only its x-coordinate; every
	/// caller normalises the curve first.
	/// </summary>
	private void XMUL(EcPoint Q, EcPoint P, int[] k, int kbits, EcCurve curve) {
		EcPoint R0 = new EcPoint(gf);
		EcPoint R1 = new EcPoint(gf);
		EcPoint A24 = new EcPoint(gf);
		if (!curve.isA24ComputedAndNormalized) {
			// A24 = (A + 2C : 4C)
			gf.Fp2Add(A24.x, curve.C, curve.C);
			gf.Fp2Add(A24.z, A24.x, A24.x);
			gf.Fp2Add(A24.x, A24.x, curve.A);
		}
		else {
			gf.Fp2Copy(A24.x, curve.A24.x);
			gf.Fp2Copy(A24.z, curve.A24.z);
		}
		// R0 = (1 : 0), R1 = P
		gf.Fp2Copy(R1.x, P.x);
		gf.Fp2Copy(R1.z, P.z);
		int prevbit = 0;
		for (int i = kbits - 1; i >= 0; i--) {
			int b = Bit(k, i);
			int swap = b ^ prevbit;
			prevbit = b;
			CswapPoints(R0, R1, -swap);
			XDBLADD(R0, R1, R0, R1, P, A24);
		}
		CswapPoints(R0, R1, -prevbit);
		gf.Fp2Copy(Q.x, R0.x);
		gf.Fp2Copy(Q.z, R0.z);
	}

	/// <summary>
	/// xDBLMUL, the Montgomery bi-ladder: S = [k]P + [l]Q given PQ = P - Q, for k, l below 2^kbits. Returns false,
	/// leaving S unchanged, where the differential addition formulas do not apply.
	/// </summary>
	private bool XDBLMUL(EcPoint S, EcPoint P, int[] k, EcPoint Q, int[] l, EcPoint PQ, int kbits, EcCurve curve) {
		// differential additions formulas are invalid in this case; C makes this validity bit public
		int invalidInput = gf.Fp2IsZero(P.x) | gf.Fp2IsZero(P.z) | gf.Fp2IsZero(Q.x) | gf.Fp2IsZero(Q.z) | gf.Fp2IsZero(PQ.x) | gf.Fp2IsZero(PQ.z);
		if (invalidInput != 0) {
			return false;
		}
		// Derive sigma according to parity
		int bitk0 = k[0] & 1;
		int bitl0 = l[0] & 1;
		int maskk = -bitk0;
		// parity masks: 0 if even, otherwise all ones
		int maskl = -bitl0;
		int[] sigma = new int[2];
		sigma[0] = bitk0 ^ 1;
		sigma[1] = bitl0 ^ 1;
		int evens = sigma[0] + sigma[1];
		// count number of even scalars
		int mevens = -(evens & 1);
		// all ones if exactly one scalar is even
		// If k and l are both even or both odd, pick sigma = (0, 1)
		sigma[0] = sigma[0] & mevens;
		sigma[1] = (sigma[1] & mevens) | (1 & ~mevens);
		// Convert even scalars to odd: k - 1 taken mod 2^kbits, so that k = 0 gives 2^kbits - 1
		int[] kt = MinusOne(k, kbits);
		int[] lt = MinusOne(l, kbits);
		int[] tmp = (int[])((int[])k.Clone());
		CswapLimbs(kt, tmp, maskk);
		tmp = (int[])((int[])l.Clone());
		CswapLimbs(lt, tmp, maskl);
		// Scalar recoding
		int[] r = new int[2 * kbits];
		int preSigma = 0;
		for (int i = 0; i < kbits; i++) {
			// If sigma[0] = 1 swap k_t and l_t
			CswapLimbs(kt, lt, -(sigma[0] ^ preSigma));
			int bs1Ip1;
			int bs2Ip1;
			if (i == kbits - 1) {
				bs1Ip1 = 0;
				bs2Ip1 = 0;
			}
			else {
				bs1Ip1 = kt[0] & 1;
				ShiftRightOne(kt);
				bs2Ip1 = lt[0] & 1;
				ShiftRightOne(lt);
			}
			int bs1I = kt[0] & 1;
			int bs2I = lt[0] & 1;
			r[2 * i] = bs1I ^ bs1Ip1;
			r[2 * i + 1] = bs2I ^ bs2Ip1;
			// Revert sigma if second bit, r_(2i+1), is 1
			preSigma = sigma[0];
			maskk = -r[2 * i + 1];
			int temp = ((sigma[0] ^ sigma[1]) & maskk) ^ sigma[0];
			sigma[1] = ((sigma[1] ^ sigma[0]) & maskk) ^ sigma[1];
			sigma[0] = temp;
		}
		// Point initialization
		EcPoint[] R = new EcPoint[] { new EcPoint(gf), new EcPoint(gf), new EcPoint(gf) };
		EcPoint[] T = new EcPoint[] { new EcPoint(gf), new EcPoint(gf), new EcPoint(gf) };
		maskk = -sigma[0];
		SelectPoint(R[1], P, Q, maskk);
		SelectPoint(R[2], Q, P, maskk);
		EcPoint diff1a = EcPoint.CopyOf(R[1]);
		EcPoint diff1b = EcPoint.CopyOf(R[2]);
		// Initialize DIFF2a <- P+Q, DIFF2b <- P-Q
		XADD(R[2], R[1], R[2], PQ);
		if (HasZeroCoordinate(R[2])) {
			return false;
			// non valid formulas; C makes this validity bit public
		}
		EcPoint diff2a = EcPoint.CopyOf(R[2]);
		EcPoint diff2b = EcPoint.CopyOf(PQ);
		// whether A = 0 is a public property of the curve, as in C
		bool aIsZero = gf.Fp2IsZero(curve.A) != 0;
		// Main loop
		for (int i = kbits - 1; i >= 0; i--) {
			int h = r[2 * i] + r[2 * i + 1];
			// in {0, 1, 2}
			maskk = -(h & 1);
			SelectPoint(T[0], R[0], R[1], maskk);
			maskk = -(h >> 1);
			SelectPoint(T[0], T[0], R[2], maskk);
			if (aIsZero) {
				XDBL_E0(T[0], T[0]);
			}
			else {
				XDBL_A24(T[0], T[0], curve.A24, true);
			}
			maskk = -r[2 * i + 1];
			// in {0, 1}
			SelectPoint(T[1], R[0], R[1], maskk);
			SelectPoint(T[2], R[1], R[2], maskk);
			CswapPoints(diff1a, diff1b, maskk);
			XADD(T[1], T[1], T[2], diff1a);
			XADD(T[2], R[0], R[2], diff2a);
			// If hw (mod 2) = 1 then swap DIFF2a and DIFF2b
			maskk = -(h & 1);
			CswapPoints(diff2a, diff2b, maskk);
			// R <- T
			EcPoint.Copy(R[0], T[0]);
			EcPoint.Copy(R[1], T[1]);
			EcPoint.Copy(R[2], T[2]);
		}
		// Output R[evens]
		SelectPoint(S, R[0], R[1], mevens);
		maskk = -(bitk0 & bitl0);
		SelectPoint(S, S, R[2], maskk);
		return true;
	}

	/// <summary>
	/// <c>ec_ladder3pt</c>: R = P + [m]Q given PQ = P - Q, with the curve's A24 normalised, for 0 &lt;= m &lt;
	/// 2^<c>orderBits</c>. As in C it runs over every bit of its <c>NWORDS_ORDER</c>-word scalar. Returns false,
	/// leaving R unchanged, if A24 is not normalised or PQ has a zero coordinate.
	/// </summary>
	internal bool Ladder3pt(EcPoint R, BigInteger m, EcPoint P, EcPoint Q, EcPoint PQ, EcCurve E) {
		if (gf.Fp2IsOne(E.A24.z) == 0) {
			return false;
		}
		// Formulas are not valid in that case
		if (HasZeroCoordinate(PQ)) {
			return false;
		}
		EcPoint X0 = EcPoint.CopyOf(Q);
		EcPoint X1 = EcPoint.CopyOf(P);
		EcPoint X2 = EcPoint.CopyOf(PQ);
		int[] s = ScalarLimbs(m, orderBits);
		for (int i = 0; i < orderBits; i++) {
			int swap = Bit(s, i) - 1;
			CswapPoints(X1, X2, swap);
			XDBLADD(X0, X1, X0, X1, X2, E.A24);
			CswapPoints(X1, X2, swap);
		}
		EcPoint.Copy(R, X1);
		return true;
	}

	/// <summary><c>ec_dbl</c>: res = [2]P.</summary>
	internal void Dbl(EcPoint res, EcPoint P, EcCurve curve) {
		// If A24 = ((A+2)/4 : 1) we save multiplications
		if (curve.isA24ComputedAndNormalized) {
			XDBL_A24(res, P, curve.A24, true);
		}
		else {
			// Otherwise we compute A24 on the fly for doubling
			XDBL(res, P, curve.A, curve.C);
		}
	}

	/// <summary><c>ec_dbl_iter</c>: res = [2^n]P; normalises the curve's A24 first when n &gt; 50.</summary>
	internal void DblIter(EcPoint res, int n, EcPoint P, EcCurve curve) {
		if (n == 0) {
			EcPoint.Copy(res, P);
			return;
		}
		// When the chain is long enough, we should normalise A24
		if (n > 50) {
			CurveNormalizeA24(curve);
		}
		// When A24 is normalized we can save some multiplications
		if (curve.isA24ComputedAndNormalized) {
			XDBL_A24(res, P, curve.A24, true);
			for (int i = 0; i < n - 1; i++) {
				XDBL_A24(res, res, curve.A24, true);
			}
		}
		else {
			// Otherwise we do normal doubling
			XDBL(res, P, curve.A, curve.C);
			for (int i = 0; i < n - 1; i++) {
				XDBL(res, res, curve.A, curve.C);
			}
		}
	}

	/// <summary><c>ec_dbl_iter_basis</c>: doubles P, Q and P - Q of B n times each.</summary>
	internal void DblIterBasis(EcBasis res, int n, EcBasis B, EcCurve curve) {
		DblIter(res.P, n, B.P, curve);
		DblIter(res.Q, n, B.Q, curve);
		DblIter(res.PmQ, n, B.PmQ, curve);
	}

	/// <summary>
	/// <c>ec_mul</c>: res = [scalar]P over the low kbits bits of scalar; normalises A24 first when kbits &gt; 50.
	/// </summary>
	internal void Mul(EcPoint res, BigInteger scalar, int kbits, EcPoint P, EcCurve curve) {
		// For large scalars it's worth normalising anyway
		if (kbits > 50) {
			CurveNormalizeA24(curve);
		}
		XMUL(res, P, ScalarLimbs(scalar, kbits), kbits, curve);
	}

	/// <summary>
	/// <c>ec_biscalar_mul</c>: res = [scalarP]P + [scalarQ]Q for the basis PQ, over the low kbits bits of the
	/// scalars. Returns false, leaving res unchanged, if P - Q is the point at infinity or the formulas do not apply.
	/// </summary>
	internal bool BiscalarMul(EcPoint res, BigInteger scalarP, BigInteger scalarQ, int kbits, EcBasis PQ, EcCurve curve) {
		if (gf.Fp2IsZero(PQ.PmQ.z) != 0) {
			return false;
		}
		// Differential additions behave badly when PmQ = (0:1), so we need to treat this case specifically. Since we
		// assume P, Q are a basis, this can happen only if kbits == 1
		if (kbits == 1) {
			// Sanity check: our basis should be given by 2-torsion points
			if (!IsTwoTorsion(PQ.P, curve) || !IsTwoTorsion(PQ.Q, curve) || !IsTwoTorsion(PQ.PmQ, curve)) {
				return false;
			}
			// res <- (1:0), P, Q or PmQ according to the scalar parity bits
			int bP = ScalarLimbs(scalarP, 1)[0];
			int bQ = ScalarLimbs(scalarQ, 1)[0];
			EcPoint T0 = new EcPoint(gf);
			EcPoint T1 = new EcPoint(gf);
			SelectPoint(T0, T0, PQ.Q, -bQ);
			// bP = 0: (1:0) or Q
			SelectPoint(T1, PQ.P, PQ.PmQ, -bQ);
			// bP = 1: P or PmQ
			SelectPoint(res, T0, T1, -bP);
			return true;
		}
		else {
			EcCurve E = EcCurve.CopyOf(curve);
			int[] k = ScalarLimbs(scalarP, kbits);
			int[] l = ScalarLimbs(scalarQ, kbits);
			if (gf.Fp2IsZero(curve.A) == 0) {
				// If A is not zero normalize
				CurveNormalizeA24(E);
			}
			return XDBLMUL(res, PQ.P, k, PQ.Q, l, PQ.PmQ, kbits, E);
		}
	}

	/// <summary>
	/// <c>ec_biscalar_mul_verif</c>: res = [scalarP]P + [scalarQ]Q for the basis PQ, over the low kbits bits of the
	/// scalars, adapted from Algorithm 9 (EUCLID2D) of eprint 2017/212 - faster than <c>biscalarMul</c> and variable
	/// time, for verification. Returns false, leaving res unchanged, if both scalars are zero or the differential
	/// addition formulas meet a zero coordinate. Normalises the curve's A24 when A != 0.
	/// </summary>
	internal bool BiscalarMulVerif(EcPoint res, BigInteger scalarP, BigInteger scalarQ, int kbits, EcBasis PQ, EcCurve curve) {
		// Differential addition formulas are invalid when P, Q or P-Q have zero coordinates.
		if (HasZeroCoordinate(PQ.P) || HasZeroCoordinate(PQ.Q) || HasZeroCoordinate(PQ.PmQ)) {
			return false;
		}
		BigInteger s0 = LowBits(scalarP, kbits);
		BigInteger s1 = LowBits(scalarQ, kbits);
		if (s0.Signum() == 0 && s1.Signum() == 0) {
			return false;
		}
		EcPoint x0 = EcPoint.CopyOf(PQ.P);
		EcPoint x1 = EcPoint.CopyOf(PQ.Q);
		EcPoint xdiff = EcPoint.CopyOf(PQ.PmQ);
		EcPoint xtmp = new EcPoint(gf);
		if (gf.Fp2IsZero(curve.A) == 0) {
			// If A is not zero normalize
			CurveNormalizeA24(curve);
		}
		while (s0.Signum() != 0) {
			if (s1.CompareTo(s0) < 0) {
				BigInteger t = s0;
				s0 = s1;
				s1 = t;
				SwapPoints(x0, x1);
			}
			BigInteger t0 = s0.ShiftLeft(2);
			// t0 = 4*s0
			if (s1.CompareTo(t0) < 0) {
				s1 = s1.Subtract(s0);
				EcPoint.Copy(xtmp, x0);
				XADD(x0, x1, x0, xdiff);
				EcPoint.Copy(xdiff, xtmp);
				if (HasZeroCoordinate(x0)) {
					return false;
					// non valid formulas
				}
			}
			else if (s1.TestBit(0) == s0.TestBit(0)) {
				s1 = s1.Subtract(s0).ShiftRight(1);
				XADD(x0, x1, x0, xdiff);
				XDBL_A24(x1, x1, curve.A24, curve.isA24ComputedAndNormalized);
				if (HasZeroCoordinate(x0) || HasZeroCoordinate(x1)) {
					return false;
					// non valid formulas
				}
			}
			else if (!s1.TestBit(0)) {
				s1 = s1.ShiftRight(1);
				XADD(xdiff, x1, xdiff, x0);
				XDBL_A24(x1, x1, curve.A24, curve.isA24ComputedAndNormalized);
				if (HasZeroCoordinate(xdiff) || HasZeroCoordinate(x1)) {
					return false;
					// non valid formulas
				}
			}
			else {
				s0 = s0.ShiftRight(1);
				XADD(xdiff, x0, xdiff, x1);
				XDBL_A24(x0, x0, curve.A24, curve.isA24ComputedAndNormalized);
				if (HasZeroCoordinate(xdiff) || HasZeroCoordinate(x0)) {
					return false;
					// non valid formulas
				}
			}
		}
		while (!s1.TestBit(0)) {
			s1 = s1.ShiftRight(1);
			XDBL_A24(x1, x1, curve.A24, curve.isA24ComputedAndNormalized);
		}
		if (!s1.Equals(BigIntegers.One)) {
			Mul(x1, s1, kbits, x1, curve);
		}
		if (HasZeroCoordinate(x1)) {
			return false;
			// non valid formulas
		}
		EcPoint.Copy(res, x1);
		return true;
	}

	/// <summary>
	/// <c>ec_points_to_bary_coordinates</c>: given P, Q and P - Q, returns (u, v, w) with P + Q = (u - v : w) and
	/// P - Q = (u + v : w).
	/// </summary>
	internal void PointsToBaryCoordinates(EcBaryCoordinates uvw, EcPoint P, EcPoint Q, EcPoint PmQ) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		Fp2 t3 = new Fp2();
		gf.Fp2Add(t0, P.x, P.z);
		// t0 = xP + zP
		gf.Fp2Sub(t1, P.x, P.z);
		// t1 = xP - zP
		gf.Fp2Add(t2, Q.x, Q.z);
		// t2 = xQ + zQ
		gf.Fp2Sub(t3, Q.x, Q.z);
		// t3 = xQ - zQ
		gf.Fp2Mul(t0, t0, t3);
		// t0 = (xP + zP)(xQ - zQ)
		gf.Fp2Mul(t1, t1, t2);
		// t1 = (xP - zP)(xQ + zQ)
		gf.Fp2Add(t2, t1, t0);
		// t2 = lambda
		gf.Fp2Sub(t3, t1, t0);
		// t3 = mu
		gf.Fp2Mul(t0, PmQ.z, t2);
		// t0 = lambda * z_{PmQ}
		gf.Fp2Sqr(t0, t0);
		// t0 = (lambda * z_{PmQ})^2
		gf.Fp2Mul(t1, t3, PmQ.x);
		// t1 = mu * x_{PmQ}
		gf.Fp2Mul(t2, t3, PmQ.z);
		// t2 = mu * z_{PmQ}
		gf.Fp2Sqr(t3, t1);
		// t3 = (mu * x_{PmQ})^2
		gf.Fp2Add(uvw.u, t3, t0);
		// u = (mu * x_{PmQ})^2 + (lambda * z_{PmQ})^2
		gf.Fp2Sub(uvw.v, t3, t0);
		// v = (mu * x_{PmQ})^2 - (lambda * z_{PmQ})^2
		gf.Fp2Mul(uvw.w, t1, t2);
		// w = mu^2 * z_{PmQ} * x_{PmQ}
		gf.Fp2Add(uvw.w, uvw.w, uvw.w);
		// w = 2(mu^2 * z_{PmQ} * x_{PmQ})
	}

	/// <summary>
	/// <c>ibz_copy_bits</c>: the low <c>bits</c> bits of x, the two's complement ones for a negative x.
	/// </summary>
	internal static BigInteger LowBits(BigInteger x, int bits) {
		return x.And(BigIntegers.One.ShiftLeft(bits).Subtract(BigIntegers.One));
	}
}
