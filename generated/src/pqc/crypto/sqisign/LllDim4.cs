namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// The reduction of the 4-dimensional lattices the response is sampled from: port of
/// <c>src/quaternion/ref/lvlx/lll/lll_dim4.c</c> and <c>lll/lll_lg2.c</c>.
/// </summary>
/// <remarks>
/// <para>
/// The input is the inert-HNF basis of a product of two O0-ideals. Its dual has a closed-form LDL decomposition, which
/// is reduced in fixed point (scale 2^<c>FP_P_BITS</c>) by <c>CT_LLL_TOURS</c> odd-even tours of BKZ-2 over the three
/// adjacent pairs, each pair reduced by a Lehmer-style Lagrange-Gauss on its 2x2 Gram matrix; then an exact Minkowski
/// selection sorts 27 candidate vectors by norm (a bitonic network, ties included) and keeps the first four independent
/// ones. The result, the transform and the approximate dual Gram diagonal fix the box the response is sampled from,
/// so all of this is ported operation by operation, every truncation to a bound included.
/// </para>
/// <para>
/// As in C the reduction runs in constant time: the integers are <see cref="IbzCt"/> cells under <see cref="MpCt"/>, whose sizes
/// are fixed by public bounds; shifts and window offsets derived from secret bit sizes go through the masked shifts and
/// extraction of <see cref="MpCt"/>; the decisions on secret words in the Lagrange-Gauss kernel, the compare-exchanges of the
/// sorting network, the selection of independent candidates and the sign canonicalisation are masks, not branches.
/// The entry point converts from and to <see cref="Ibz"/>, which is not constant time: the conversion takes time that
/// depends on the size of the values.
/// </para>
/// </remarks>
internal sealed partial class LllDim4 {
	/// <summary>lll_lg2.c's <c>THRESHOLD_PARAM</c> and <c>EXTRACT_W_PARAM</c>.</summary>
	private const int THRESHOLD_PARAM = 29;

	private const int EXTRACT_W_PARAM = 2 * THRESHOLD_PARAM + 3;

	private const int MK_N_TOTAL = 32;

	/// <summary>
	/// <c>MK_T_SUB</c>: one representative of each +-pair of the 26 non-zero points of {-1, 0, 1}^3.
	/// </summary>
	private static readonly int[][] MK_T_SUB = new int[][] { new int[] { 0, 0, 1 }, new int[] { 0, 1, -1 }, new int[] { 0, 1, 0 }, new int[] { 0, 1, 1 }, new int[] { 1, -1, -1 }, new int[] { 1, -1, 0 }, new int[] { 1, -1, 1 }, new int[] { 1, 0, -1 }, new int[] { 1, 0, 0 }, new int[] { 1, 0, 1 }, new int[] { 1, 1, -1 }, new int[] { 1, 1, 0 }, new int[] { 1, 1, 1 } };

	/// <summary><c>QUAT_SIGMA</c>: the pair swap applied to the output transform.</summary>
	private static readonly int[] QUAT_SIGMA = new int[] { 2, 3, 0, 1 };

	private readonly MpCt ct;

	private readonly LllConfig cfg;

	/// <summary><c>ibz_const_zero</c>.</summary>
	private readonly IbzCt zero;

	private readonly int lgLdlWbits;

	private readonly int lgExtraShiftMax;

	private readonly int mkWork;

	private readonly int mkNormBits;

	private readonly int mkKeyBits;

	private readonly int mkT0Bits;

	private readonly int mkAtotalBits;

	internal LllDim4(int maxBits, LllConfig cfg) {
		this.ct = new MpCt(maxBits);
		this.cfg = cfg;
		this.zero = this.ct.NewIbz();
		this.lgLdlWbits = cfg.fpEBits + 16;
		this.lgExtraShiftMax = (cfg.gramTotBits - THRESHOLD_PARAM + 2) / 2;
		this.mkWork = cfg.fpLBits;
		this.mkNormBits = cfg.quatGramBits;
		this.mkKeyBits = mkNormBits;
		this.mkT0Bits = cfg.fpLBits - cfg.fpPBits + 16;
		this.mkAtotalBits = cfg.quatAinvBits;
	}

	/// <summary>
	/// <c>fp_ldl_t</c>: the dual LDL state, D raw, L at scale 2^P, Ainv the exact inverse transform.
	/// </summary>
	internal sealed partial class Ldl {
		internal readonly IbzCt[] D;

		internal readonly IbzCt[][] L;

		internal readonly IbzCt[][] Ainv;

		internal Ldl(MpCt ct) {
			D = ct.Vec(4);
			L = ct.Mat(4, 4);
			Ainv = ct.Mat(4, 4);
		}
	}

	/// <summary>
	/// <c>quat_lll_gram2_t</c>, without the scale exponent e, which nothing reads: the binary form [[a, b], [b, c]].
	/// </summary>
	internal sealed partial class Gram2 {
		internal readonly IbzCt a;

		internal readonly IbzCt b;

		internal readonly IbzCt c;

		internal Gram2(MpCt ct) {
			a = ct.NewIbz();
			b = ct.NewIbz();
			c = ct.NewIbz();
		}
	}

	// ---- machine-word helpers ------------------------------------------------------------------------------------
	/// <summary>1 if x == 0, else 0.</summary>
	private static long IsZero(long x) {
		return MpCt.NonZero64(x) ^ 1;
	}

	// ---- lll_lg2.c: the block Gram matrix -------------------------------------------------------------------------
	/// <summary>
	/// <c>quat_lll_materialise_block</c>: (a, b, c) = (D_k, mu D_k, D_{k+1} + mu^2 D_k), shifted right by the e that
	/// makes them fit <c>GRAM_TOT_BITS</c>.
	/// </summary>
	private void MaterialiseBlock(LllDim4.Gram2 @out, IbzCt Dk, IbzCt Dkp1, IbzCt mu, int P) {
		IbzCt bFull = ct.NewIbz();
		ct.CtHighmulP(bFull, mu, Dk, P, lgLdlWbits);
		IbzCt muBfull = ct.NewIbz();
		IbzCt cFull = ct.NewIbz();
		ct.CtHighmulP(muBfull, mu, bFull, P, lgLdlWbits);
		ct.AddAndSetBound(cFull, Dkp1, muBfull, lgLdlWbits);
		IbzCt sumAc = ct.NewIbz();
		ct.AddAndSetBound(sumAc, Dk, cFull, lgLdlWbits + 1);
		int bs = MpCt.BitsizeCt(sumAc);
		int e = MpCt.Max0(bs - (cfg.gramTotBits - 1));
		int maxE = lgLdlWbits + 1;
		ct.CtShift(@out.a, Dk, -e, maxE, cfg.gramTotBits);
		ct.CtShift(@out.b, bFull, -e, maxE, cfg.gramTotBits);
		ct.CtShift(@out.c, cFull, -e, maxE, cfg.gramTotBits);
	}

	/// <summary><c>fast_log2_ratio</c>: k with |a/b - 2^k| roughly minimal.</summary>
	private static int FastLog2Ratio(long a, long b, int clzB) {
		int clzA = MpCt.Clz64(a | 1);
		long normA = (a << clzA) >>> 2;
		long normB = (b << clzB) >>> 2;
		long threeB = 3 * normB;
		int inc = (int)(1 - MpCt.LtU64(normA << 1, threeB));
		int dec = (int)MpCt.LtU64(normA << 2, threeB);
		return (clzB - clzA) + inc - dec;
	}

	/// <summary>
	/// <c>partial_gram_msb</c>: Lagrange-Gauss steps on the leading words of [[a, b], [b, c]], into M.
	/// </summary>
	private static void PartialGramMsb(long a, long b, long c, int[] M, long swap) {
		int u00 = 1;
		int u01 = 0;
		int u10 = 0;
		int u11 = 1;
		long valid = -1L;
		long globalSwap = MpCt.Mask64(swap);
		for (int i = 0; i < THRESHOLD_PARAM / 2 + 2; i++) {
			// 1. either is zero
			valid &= ~MpCt.Mask64(IsZero(a) | IsZero(c));
			// 2. b >= 0
			int negate = (int)((b >> 63) & valid);
			long bAbs = MpCt.Abs64(b);
			b = bAbs;
			u00 = (u00 ^ negate) - negate;
			u10 = (u10 ^ negate) - negate;
			// 2. a <= c
			long swapMask = -MpCt.LtU64(c, a) & valid;
			valid &= ~swapMask | globalSwap;
			long actualSwap = swapMask & globalSwap;
			long t = (a ^ c) & actualSwap;
			a ^= t;
			c ^= t;
			int am = (int)actualSwap;
			int ti = (u00 ^ u01) & am;
			u00 ^= ti;
			u01 ^= ti;
			ti = (u10 ^ u11) & am;
			u10 ^= ti;
			u11 ^= ti;
			// 3. global stopping condition (2 |b| <= a)
			valid &= -MpCt.LtU64(a, 2 * bAbs);
			// 4. local stopping condition
			int clzA = MpCt.Clz64(a | 1);
			int clzC = MpCt.Clz64(c | 1);
			int lim = 64 - EXTRACT_W_PARAM + THRESHOLD_PARAM;
			valid &= ~MpCt.Mask64((1 - MpCt.LtI32(clzA, lim)) | (1 - MpCt.LtI32(clzC, lim)));
			// 5. shift
			int k = FastLog2Ratio(bAbs, a, clzA);
			k = MpCt.Max32(0, k);
			// 6. update
			c -= ((bAbs << (k + 1)) - (a << (2 * k))) & valid;
			b -= (a << k) & valid;
			u01 -= (u00 << k) & (int)valid;
			u11 -= (u10 << k) & (int)valid;
		}
		M[0] = u00;
		M[1] = u01;
		M[2] = u10;
		M[3] = u11;
	}

	/// <summary>
	/// <c>apply_matrix_2x2_shift</c>: the form under the transform M, with the extra shift on the off terms.
	/// </summary>
	private void ApplyMatrix2x2Shift(IbzCt a, IbzCt b, IbzCt c, int[] M, int extraShift, int wbits) {
		int m00 = M[0];
		int m01 = M[1];
		int m10 = M[2];
		int m11 = M[3];
		int ca0 = m00 * m00;
		int ca1 = 2 * m00 * m10;
		int ca2 = m10 * m10;
		int cb0 = m00 * m01;
		int cb1 = m00 * m11 + m01 * m10;
		int cb2 = m10 * m11;
		int cc0 = m01 * m01;
		int cc1 = 2 * m01 * m11;
		int cc2 = m11 * m11;
		IbzCt na = ct.NewIbz();
		IbzCt nb = ct.NewIbz();
		IbzCt nc = ct.NewIbz();
		IbzCt t = ct.NewIbz();
		ct.MulByIntAndSetBound(na, a, ca0, wbits);
		ct.MulByIntAndSetBound(t, b, ca1, wbits);
		ct.AddAndSetBound(na, na, t, wbits);
		ct.MulByIntAndSetBound(t, c, ca2, wbits);
		ct.AddAndSetBound(na, na, t, wbits);
		IbzCt aShifted = ct.NewIbz();
		ct.CtShl(aShifted, a, extraShift, lgExtraShiftMax, wbits);
		IbzCt bShifted = ct.NewIbz();
		ct.CtShl(bShifted, b, extraShift, lgExtraShiftMax, wbits);
		ct.MulByIntAndSetBound(nb, aShifted, cb0, wbits);
		ct.MulByIntAndSetBound(t, b, cb1, wbits);
		ct.AddAndSetBound(nb, nb, t, wbits);
		ct.MulByIntAndSetBound(t, c, cb2, wbits);
		ct.AddAndSetBound(nb, nb, t, wbits);
		ct.CtShl(aShifted, a, 2 * extraShift, 2 * lgExtraShiftMax, wbits);
		ct.MulByIntAndSetBound(nc, aShifted, cc0, wbits);
		ct.MulByIntAndSetBound(t, bShifted, cc1, wbits);
		ct.AddAndSetBound(nc, nc, t, wbits);
		ct.MulByIntAndSetBound(t, c, cc2, wbits);
		ct.AddAndSetBound(nc, nc, t, wbits);
		MpCt.Copy(a, na);
		MpCt.Copy(b, nb);
		MpCt.Copy(c, nc);
	}

	/// <summary><c>apply_matrix_to_U_shift</c>: U = U * M, with the extra shift on the second column.</summary>
	private void ApplyMatrixToUShift(IbzCt[][] U, int[] M, int extraShift) {
		int ub = cfg.fpUBits;
		IbzCt nu00 = ct.NewIbz();
		IbzCt nu10 = ct.NewIbz();
		IbzCt nu01 = ct.NewIbz();
		IbzCt nu11 = ct.NewIbz();
		IbzCt t = ct.NewIbz();
		ct.MulByIntAndSetBound(nu00, U[0][0], M[0], ub);
		ct.MulByIntAndSetBound(t, U[0][1], M[2], ub);
		ct.AddAndSetBound(nu00, nu00, t, ub);
		ct.MulByIntAndSetBound(nu10, U[1][0], M[0], ub);
		ct.MulByIntAndSetBound(t, U[1][1], M[2], ub);
		ct.AddAndSetBound(nu10, nu10, t, ub);
		IbzCt uShifted = ct.NewIbz();
		ct.CtShl(uShifted, U[0][0], extraShift, lgExtraShiftMax, ub);
		ct.MulByIntAndSetBound(nu01, uShifted, M[1], ub);
		ct.MulByIntAndSetBound(t, U[0][1], M[3], ub);
		ct.AddAndSetBound(nu01, nu01, t, ub);
		ct.CtShl(uShifted, U[1][0], extraShift, lgExtraShiftMax, ub);
		ct.MulByIntAndSetBound(nu11, uShifted, M[1], ub);
		ct.MulByIntAndSetBound(t, U[1][1], M[3], ub);
		ct.AddAndSetBound(nu11, nu11, t, ub);
		MpCt.Copy(U[0][0], nu00);
		MpCt.Copy(U[1][0], nu10);
		MpCt.Copy(U[0][1], nu01);
		MpCt.Copy(U[1][1], nu11);
	}

	/// <summary>
	/// <c>quat_lll_gram_lehmer</c>: Lagrange-Gauss reduce the form g in place, U the transform (column convention).
	/// </summary>
	private void GramLehmer(LllDim4.Gram2 g, IbzCt[][] U, int outerIters) {
		int[] M = new int[4];
		ct.Set(U[0][0], 1, 2);
		ct.Set(U[0][1], 0, 2);
		ct.Set(U[1][0], 0, 2);
		ct.Set(U[1][1], 1, 2);
		ct.SetBoundCt(U[0][0], cfg.fpUBits);
		ct.SetBoundCt(U[0][1], cfg.fpUBits);
		ct.SetBoundCt(U[1][0], cfg.fpUBits);
		ct.SetBoundCt(U[1][1], cfg.fpUBits);
		ct.SetBoundCt(g.a, cfg.gramWorkBits);
		ct.SetBoundCt(g.b, cfg.gramWorkBits);
		ct.SetBoundCt(g.c, cfg.gramWorkBits);
		for (int i = 0; i < outerIters; i++) {
			// 1. swap if c < a
			IbzCt diff = ct.NewIbz();
			ct.Sub(diff, g.c, g.a);
			long borrow = ~MpCt.IsPositive(diff);
			ct.Cswap(g.a, g.c, borrow);
			ct.Cswap(U[0][0], U[0][1], borrow);
			ct.Cswap(U[1][0], U[1][1], borrow);
			// 2. shifts
			int bitsA = MpCt.BitsizeCt(g.a);
			int bitsC = MpCt.BitsizeCt(g.c);
			int rho = bitsC - bitsA;
			int largeDiff = 1 - MpCt.LtI32(rho, THRESHOLD_PARAM);
			int bitsFromC = MpCt.Max32(bitsC - EXTRACT_W_PARAM, 0);
			int extraShift = MpCt.Select32(largeDiff, (rho - THRESHOLD_PARAM + 2) >> 1, 0);
			int bitsFromA = MpCt.Select32(largeDiff, bitsFromC - 2 * extraShift, bitsFromC);
			int bitsFromB = MpCt.Select32(largeDiff, bitsFromC - extraShift, bitsFromC);
			// 3. leading words
			long pa = MpCt.ExtractU64(g.a, bitsFromA);
			long pb = MpCt.ExtractI64(g.b, bitsFromB);
			long pc = MpCt.ExtractU64(g.c, bitsFromC);
			// 5. reduction on the leading words
			PartialGramMsb(pa, pb, pc, M, 1 - largeDiff);
			// 6. apply
			ApplyMatrix2x2Shift(g.a, g.b, g.c, M, extraShift, cfg.gramWorkBits);
			ApplyMatrixToUShift(U, M, extraShift);
		}
		ct.SetBoundCt(U[0][0], cfg.fpUBits);
		ct.SetBoundCt(U[0][1], cfg.fpUBits);
		ct.SetBoundCt(U[1][0], cfg.fpUBits);
		ct.SetBoundCt(U[1][1], cfg.fpUBits);
	}

	// ---- lll_dim4.c part 1: the LDL state -------------------------------------------------------------------------
	/// <summary><c>set_neg_ratio</c>: out = -X / (2N) at scale 2^P, through the reciprocal R of 2N.</summary>
	private void SetNegRatio(IbzCt @out, IbzCt X, IbzCt R, int s2N, int maxShift) {
		IbzCt ratio = ct.NewIbz();
		IbzCt neg = ct.NewIbz();
		ct.CtHighmulS(ratio, X, R, -s2N, maxShift, cfg.fpEBits);
		MpCt.Neg(neg, ratio);
		ct.SetBoundCt(neg, cfg.fpEBits);
		MpCt.Copy(@out, neg);
	}

	/// <summary>
	/// <c>fp_ldl_init_dual</c>: the closed-form dual LDL of the HNF (2N, B, C, Dq, E, p), size-reduced.
	/// </summary>
	private void LdlInitDual(LllDim4.Ldl st, IbzCt twoN, IbzCt B, IbzCt C, IbzCt Dq, IbzCt E, IbzCt p, int P) {
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				ct.Set(st.L[i][j], 0, 2);
				ct.SetBoundCt(st.L[i][j], cfg.fpLBits);
			}
		}
		for (int i = 0; i < 4; i++) {
			ct.Set(st.L[i][i], 1, 2);
			ct.Mul2exp(st.L[i][i], st.L[i][i], P);
			ct.SetBoundCt(st.L[i][i], cfg.fpLBits);
		}
		IbzCt twoNSq = ct.NewIbz();
		ct.Mul(twoNSq, twoN, twoN);
		ct.CtShift(twoNSq, twoNSq, -cfg.fpDShift, cfg.fpDShift, cfg.fpEBits);
		MpCt.Copy(st.D[0], twoNSq);
		MpCt.Copy(st.D[1], twoNSq);
		IbzCt pLocal = ct.NewIbz();
		MpCt.Copy(pLocal, p);
		ct.CtShift(pLocal, pLocal, -cfg.fpDShift, cfg.fpDShift, cfg.fpEBits);
		MpCt.Copy(st.D[2], pLocal);
		MpCt.Copy(st.D[3], pLocal);
		IbzCt R = ct.NewIbz();
		int s2N = ct.CtFpRecip(R, twoN, P, LllConfig.FP_NR_ROUNDS);
		int maxShift = twoN.bitlen;
		SetNegRatio(st.L[2][0], E, R, s2N, maxShift);
		SetNegRatio(st.L[2][1], Dq, R, s2N, maxShift);
		SetNegRatio(st.L[3][0], C, R, s2N, maxShift);
		SetNegRatio(st.L[3][1], B, R, s2N, maxShift);
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				ct.Set(st.Ainv[i][j], (i == j) ? 1 : 0, 2);
				ct.SetBoundCt(st.Ainv[i][j], cfg.fpUBits);
			}
		}
		SizeReduceFrom(st, 0, P);
	}

	/// <summary>
	/// <c>fp_update_block</c>: apply the 2x2 transform U to the block (k, k + 1), updating D, L and Ainv.
	/// </summary>
	private void UpdateBlock(LllDim4.Ldl st, int k, IbzCt[][] U, int P) {
		int kp1 = k + 1;
		int lb = cfg.fpLBits;
		int eb = cfg.fpEBits;
		int ub = cfg.fpUBits;
		int bub = cfg.blockUBits;
		IbzCt muOld = ct.NewIbz();
		MpCt.Copy(muOld, st.L[kp1][k]);
		ct.SetBoundCt(muOld, lb);
		IbzCt u00 = ct.NewIbz();
		IbzCt u01 = ct.NewIbz();
		IbzCt u10 = ct.NewIbz();
		IbzCt u11 = ct.NewIbz();
		MpCt.Copy(u00, U[0][0]);
		ct.SetBoundCt(u00, bub);
		MpCt.Copy(u01, U[0][1]);
		ct.SetBoundCt(u01, bub);
		MpCt.Copy(u10, U[1][0]);
		ct.SetBoundCt(u10, bub);
		MpCt.Copy(u11, U[1][1]);
		ct.SetBoundCt(u11, bub);
		IbzCt t1 = ct.NewIbz();
		IbzCt t2 = ct.NewIbz();
		IbzCt det = ct.NewIbz();
		ct.Mul(t1, u00, u11);
		ct.SetBoundCt(t1, 2 * bub);
		ct.Mul(t2, u01, u10);
		ct.SetBoundCt(t2, 2 * bub);
		ct.Sub(det, t1, t2);
		ct.SetBoundCt(det, 32);
		long negateDet = MpCt.CtLtMask(det, zero);
		// det == -1
		// STEP 1: the local 2x2 Gram matrix
		IbzCt s0 = ct.NewIbz();
		IbzCt m0 = ct.NewIbz();
		IbzCt eta0 = ct.NewIbz();
		ct.Mul2exp(s0, u00, P);
		ct.Mul(m0, muOld, u10);
		ct.Add(eta0, s0, m0);
		ct.SetBoundCt(eta0, P + 2);
		IbzCt s1 = ct.NewIbz();
		IbzCt m1 = ct.NewIbz();
		IbzCt eta1 = ct.NewIbz();
		ct.Mul2exp(s1, u01, P);
		ct.SetBoundCt(s1, lb);
		ct.Mul(m1, muOld, u11);
		ct.Add(eta1, s1, m1);
		ct.SetBoundCt(m1, lb);
		ct.SetBoundCt(eta1, lb);
		IbzCt eta0Sq = ct.NewIbz();
		ct.CtHighmulP(eta0Sq, eta0, eta0, P, P + 2);
		IbzCt g00 = ct.NewIbz();
		IbzCt g01 = ct.NewIbz();
		{
			IbzCt term1 = ct.NewIbz();
			IbzCt term2 = ct.NewIbz();
			ct.CtHighmulP(term1, eta0Sq, st.D[k], P, eb);
			ct.Mul(term2, st.D[kp1], u10);
			ct.SetBoundCt(term2, eb);
			ct.Mul(term2, term2, u10);
			ct.SetBoundCt(term2, eb);
			ct.Add(g00, term1, term2);
			ct.SetBoundCt(g00, eb);
		}
		{
			IbzCt eta0Eta1 = ct.NewIbz();
			IbzCt term1 = ct.NewIbz();
			IbzCt term2 = ct.NewIbz();
			ct.CtHighmulP(eta0Eta1, eta0, eta1, P, eb);
			ct.CtHighmulP(term1, eta0Eta1, st.D[k], P, eb);
			ct.Mul(term2, st.D[kp1], u10);
			ct.SetBoundCt(term2, eb);
			ct.Mul(term2, term2, u11);
			ct.SetBoundCt(term2, eb);
			ct.Add(g01, term1, term2);
			ct.SetBoundCt(g01, eb);
		}
		// STEP 2: diagonal norms and the block coefficient
		IbzCt invG00 = ct.NewIbz();
		int sG00 = ct.CtFpRecip(invG00, g00, P, LllConfig.FP_NR_ROUNDS);
		IbzCt newMu = ct.NewIbz();
		ct.CtHighmulS(newMu, g01, invG00, -sG00, lb, lb);
		IbzCt tempInv = ct.NewIbz();
		ct.CtHighmulS(tempInv, st.D[k + 1], invG00, -sG00, eb, eb);
		ct.CtHighmulP(st.D[kp1], tempInv, st.D[k], P, eb);
		MpCt.Copy(st.D[k], g00);
		ct.SetBoundCt(st.D[k], eb);
		MpCt.Copy(st.L[kp1][k], newMu);
		ct.SetBoundCt(st.L[kp1][k], lb);
		// STEP 3: left tail (j < k)
		for (int j = 0; j < k; j++) {
			IbzCt a1 = ct.NewIbz();
			IbzCt a2 = ct.NewIbz();
			IbzCt newLk = ct.NewIbz();
			ct.Mul(a1, st.L[k][j], u00);
			ct.SetBoundCt(a1, lb);
			ct.Mul(a2, st.L[kp1][j], u10);
			ct.SetBoundCt(a2, lb);
			ct.Add(newLk, a1, a2);
			ct.SetBoundCt(newLk, lb);
			IbzCt b1 = ct.NewIbz();
			IbzCt b2 = ct.NewIbz();
			IbzCt newLkp1 = ct.NewIbz();
			ct.Mul(b1, st.L[k][j], u01);
			ct.SetBoundCt(b1, lb);
			ct.Mul(b2, st.L[kp1][j], u11);
			ct.SetBoundCt(b2, lb);
			ct.Add(newLkp1, b1, b2);
			ct.SetBoundCt(newLkp1, lb);
			MpCt.Copy(st.L[k][j], newLk);
			ct.SetBoundCt(st.L[k][j], lb);
			MpCt.Copy(st.L[kp1][j], newLkp1);
			ct.SetBoundCt(st.L[kp1][j], lb);
		}
		// STEP 4: right tail (i > k + 1), with the old mu
		for (int i = kp1 + 1; i < 4; i++) {
			IbzCt oldLik = ct.NewIbz();
			IbzCt oldLikp1 = ct.NewIbz();
			MpCt.Copy(oldLik, st.L[i][k]);
			MpCt.Copy(oldLikp1, st.L[i][kp1]);
			IbzCt mIkp1 = ct.NewIbz();
			ct.CtHighmulP(mIkp1, muOld, oldLikp1, P, lb);
			IbzCt e0a = ct.NewIbz();
			IbzCt e0b = ct.NewIbz();
			IbzCt eta0L = ct.NewIbz();
			ct.Mul(e0a, oldLikp1, u00);
			ct.SetBoundCt(e0a, lb);
			ct.Mul(e0b, mIkp1, u10);
			ct.SetBoundCt(e0b, lb);
			ct.Add(eta0L, e0a, e0b);
			ct.SetBoundCt(eta0L, lb);
			IbzCt e1a = ct.NewIbz();
			IbzCt e1b = ct.NewIbz();
			IbzCt eta1L = ct.NewIbz();
			ct.Mul(e1a, oldLikp1, u01);
			ct.SetBoundCt(e1a, lb);
			ct.Mul(e1b, mIkp1, u11);
			ct.SetBoundCt(e1b, lb);
			ct.Add(eta1L, e1a, e1b);
			ct.SetBoundCt(eta1L, lb);
			IbzCt u10Lik = ct.NewIbz();
			IbzCt termKp1 = ct.NewIbz();
			ct.Mul(u10Lik, oldLik, u10);
			ct.SetBoundCt(u10Lik, lb);
			ct.Sub(termKp1, eta0L, u10Lik);
			ct.SetBoundCt(termKp1, lb);
			IbzCt newLikp1 = ct.NewIbz();
			MpCt.Cneg(newLikp1, termKp1, negateDet);
			IbzCt u11Lik = ct.NewIbz();
			IbzCt termK = ct.NewIbz();
			ct.Mul(u11Lik, oldLik, u11);
			ct.SetBoundCt(u11Lik, lb);
			ct.Sub(termK, u11Lik, eta1L);
			ct.SetBoundCt(termK, lb);
			IbzCt T0 = ct.NewIbz();
			MpCt.Cneg(T0, termK, negateDet);
			IbzCt hm = ct.NewIbz();
			IbzCt newLik = ct.NewIbz();
			ct.CtHighmulP(hm, newMu, newLikp1, P, lb);
			ct.Add(newLik, T0, hm);
			ct.SetBoundCt(newLik, lb);
			MpCt.Copy(st.L[i][k], newLik);
			ct.SetBoundCt(st.L[i][k], lb);
			MpCt.Copy(st.L[i][kp1], newLikp1);
			ct.SetBoundCt(st.L[i][kp1], lb);
		}
		// Ainv columns k, k + 1
		for (int r = 0; r < 4; r++) {
			IbzCt x = ct.NewIbz();
			IbzCt y = ct.NewIbz();
			MpCt.Copy(x, st.Ainv[r][k]);
			MpCt.Copy(y, st.Ainv[r][kp1]);
			IbzCt p1 = ct.NewIbz();
			IbzCt p2 = ct.NewIbz();
			IbzCt newk = ct.NewIbz();
			ct.Mul(p1, u11, x);
			ct.SetBoundCt(p1, ub + bub);
			ct.Mul(p2, u01, y);
			ct.Sub(newk, p1, p2);
			ct.SetBoundCt(newk, ub);
			MpCt.Cneg(newk, newk, negateDet);
			IbzCt p3 = ct.NewIbz();
			IbzCt p4 = ct.NewIbz();
			IbzCt newkp1 = ct.NewIbz();
			ct.Mul(p3, u10, x);
			ct.Mul(p4, u00, y);
			ct.Sub(newkp1, p4, p3);
			ct.SetBoundCt(newkp1, ub);
			MpCt.Cneg(newkp1, newkp1, negateDet);
			MpCt.Copy(st.Ainv[r][k], newk);
			ct.SetBoundCt(st.Ainv[r][k], ub);
			MpCt.Copy(st.Ainv[r][kp1], newkp1);
			ct.SetBoundCt(st.Ainv[r][kp1], ub);
		}
	}

	/// <summary>
	/// <c>fp_size_reduce_from</c>: |L[r][j]| &lt;= 2^(P-1) for rows r &gt;= k, mirrored on the columns of Ainv.
	/// </summary>
	private void SizeReduceFrom(LllDim4.Ldl st, int k, int P) {
		int lb = cfg.fpLBits;
		for (int r = k; r < 4; r++) {
			for (int j = r - 1; j >= 0; j--) {
				IbzCt q = ct.NewIbz();
				ct.CtRoundShiftLimb(q, st.L[r][j], P, cfg.fpHead);
				for (int m = 0; m < j; m++) {
					IbzCt prod = ct.NewIbz();
					IbzCt newv = ct.NewIbz();
					ct.SetBoundCt(st.L[j][m], cfg.fpPBits);
					ct.Mul(prod, st.L[j][m], q);
					ct.SetBoundCt(prod, lb);
					ct.Sub(newv, st.L[r][m], prod);
					ct.SetBoundCt(newv, lb);
					MpCt.Copy(st.L[r][m], newv);
				}
				{
					IbzCt prod = ct.NewIbz();
					IbzCt newv = ct.NewIbz();
					ct.Mul2exp(prod, q, P);
					ct.SetBoundCt(prod, lb);
					ct.Sub(newv, st.L[r][j], prod);
					ct.SetBoundCt(newv, lb);
					MpCt.Copy(st.L[r][j], newv);
				}
				for (int i = 0; i < 4; i++) {
					IbzCt prod = ct.NewIbz();
					IbzCt newv = ct.NewIbz();
					ct.Mul(prod, st.Ainv[i][r], q);
					ct.SetBoundCt(prod, cfg.fpUBits + cfg.fpHead);
					ct.Add(newv, st.Ainv[i][j], prod);
					ct.SetBoundCt(newv, cfg.fpUBits);
					MpCt.Copy(st.Ainv[i][j], newv);
				}
			}
		}
	}

	// ---- lll_dim4.c part 2: the LLL tours -------------------------------------------------------------------------
	/// <summary><c>ct_reduce_block</c>.</summary>
	private void ReduceBlock(LllDim4.Ldl st, int k, int P, int round) {
		LllDim4.Gram2 g = new LllDim4.Gram2(ct);
		MaterialiseBlock(g, st.D[k], st.D[k + 1], st.L[k + 1][k], P);
		IbzCt[][] U = ct.Mat(2, 2);
		GramLehmer(g, U, cfg.LgOuterItsForRound(round));
		UpdateBlock(st, k, U, P);
		SizeReduceFrom(st, k, P);
	}

	/// <summary><c>ct_lll_tour4</c>: CT_LLL_TOURS tours over the blocks 1, 0, 2.</summary>
	private void LllTour4(LllDim4.Ldl st, int P) {
		for (int t = 0; t < cfg.ctLllTours; t++) {
			ReduceBlock(st, 1, P, 3 * t);
			ReduceBlock(st, 0, P, 3 * t + 1);
			ReduceBlock(st, 2, P, 3 * t + 2);
		}
	}

	// ---- lll_dim4.c part 3: the Minkowski selection -----------------------------------------------------------------
	/// <summary><c>ct_mk_build_gram</c>: G[i][j] = sum_k D_k L[i][k] L[j][k], lower triangle.</summary>
	private void MkBuildGram(IbzCt[][] G, LllDim4.Ldl st, int P) {
		IbzCt[][] DL = ct.Mat(4, 4);
		for (int i = 0; i < 4; i++) {
			for (int k = 0; k < i; k++) {
				ct.CtHighmulP(DL[k][i], st.D[k], st.L[i][k], P, mkNormBits);
			}
			MpCt.Copy(DL[i][i], st.D[i]);
			ct.SetBoundCt(DL[i][i], mkNormBits);
		}
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j <= i; j++) {
				IbzCt acc = ct.NewIbz();
				MpCt.Copy(acc, DL[j][i]);
				ct.SetBoundCt(acc, mkNormBits);
				for (int k = 0; k < j; k++) {
					IbzCt p = ct.NewIbz();
					ct.CtHighmulP(p, DL[k][i], st.L[j][k], P, mkNormBits);
					ct.Add(acc, acc, p);
					ct.SetBoundCt(acc, mkNormBits);
				}
				MpCt.Copy(G[i][j], acc);
			}
		}
	}

	/// <summary><c>ct_mk_eval_norm</c>: t^T G t from the lower triangle.</summary>
	private void MkEvalNorm(IbzCt norm, IbzCt[][] G, int[] t) {
		IbzCt total = ct.NewIbz();
		ct.Set(total, 0, 2);
		ct.SetBoundCt(total, mkNormBits);
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j <= i; j++) {
				IbzCt term = ct.NewIbz();
				int coeff = t[i] * t[j] * ((i == j) ? 1 : 2);
				ct.MulByIntAndSetBound(term, G[i][j], coeff, mkNormBits);
				ct.Add(total, total, term);
				ct.SetBoundCt(total, mkNormBits);
			}
		}
		MpCt.Copy(norm, total);
	}

	/// <summary><c>ct_mk_eval_inner</c>: t^T G u from the lower triangle.</summary>
	private void MkEvalInner(IbzCt ip, IbzCt[][] G, int[] t, int[] u) {
		IbzCt total = ct.NewIbz();
		ct.Set(total, 0, 2);
		ct.SetBoundCt(total, mkNormBits);
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j <= i; j++) {
				IbzCt term = ct.NewIbz();
				int coeff = (i == j) ? t[i] * u[i] : t[i] * u[j] + t[j] * u[i];
				ct.MulByIntAndSetBound(term, G[i][j], coeff, mkNormBits);
				ct.Add(total, total, term);
				ct.SetBoundCt(total, mkNormBits);
			}
		}
		MpCt.Copy(ip, total);
	}

	/// <summary><c>ct_mk_t0_floor</c>: floor(-(t1 L[1][0] + t2 L[2][0] + t3 L[3][0]) / 2^P).</summary>
	private int MkT0Floor(LllDim4.Ldl st, int[] t123, int P) {
		IbzCt shift = ct.NewIbz();
		ct.Set(shift, 0, 2);
		ct.SetBoundCt(shift, mkWork);
		for (int j = 1; j <= 3; j++) {
			IbzCt term = ct.NewIbz();
			ct.MulByIntAndSetBound(term, st.L[j][0], t123[j - 1], mkWork);
			ct.Add(shift, shift, term);
			ct.SetBoundCt(shift, mkWork);
		}
		IbzCt negShift = ct.NewIbz();
		IbzCt t0f = ct.NewIbz();
		MpCt.Neg(negShift, shift);
		ct.SetBoundCt(negShift, mkWork);
		ct.CtShift(t0f, negShift, -P, mkWork, mkT0Bits);
		return MpCt.Get(t0f);
	}

	/// <summary>
	/// <c>gen_candidates</c>: the 27 candidates (b_1 and floor/ceil size-reductions) plus 5 sentinels.
	/// </summary>
	private void GenCandidates(IbzCt[] key, int[][] tv, IbzCt[][] G, LllDim4.Ldl st, int P) {
		int idx = 0;
		MkBuildGram(G, st, P);
		{
			int[] t = new int[] { 1, 0, 0, 0 };
			MkEvalNorm(key[idx], G, t);
			JavaSystem.Arraycopy(t, 0, tv[idx], 0, 4);
			idx++;
		}
		for (int s = 0; s < 13; s++) {
			int[] t123 = MK_T_SUB[s];
			int t0 = MkT0Floor(st, t123, P);
			for (int which = 0; which < 2; which++) {
				int[] t = new int[] { (sbyte)((byte)(t0 + which)), t123[0], t123[1], t123[2] };
				MkEvalNorm(key[idx], G, t);
				JavaSystem.Arraycopy(t, 0, tv[idx], 0, 4);
				idx++;
			}
		}
		IbzCt sentinel = ct.NewIbz();
		ct.Set(sentinel, 1, 2);
		ct.SetBoundCt(sentinel, mkKeyBits);
		ct.Mul2exp(sentinel, sentinel, mkKeyBits - 4);
		ct.SetBoundCt(sentinel, mkKeyBits);
		for (; idx < MK_N_TOTAL; idx++) {
			for (int c = 0; c < 4; c++) {
				tv[idx][c] = 0;
			}
			MpCt.Copy(key[idx], sentinel);
		}
	}

	/// <summary>
	/// <c>cex</c>: compare-exchange of the bitonic network (a tie swaps in a descending stage). The direction of a
	/// stage is public; the comparison and the exchange are masks.
	/// </summary>
	private void Cex(IbzCt[] key, int[][] tv, int i, int l, bool ascending) {
		long lt = MpCt.CtLtMask(key[l], key[i]);
		long swap = ascending ? lt : ~lt;
		ct.Cswap(key[i], key[l], swap);
		int m = (int)swap;
		for (int c = 0; c < 4; c++) {
			int t = (tv[i][c] ^ tv[l][c]) & m;
			tv[i][c] ^= t;
			tv[l][c] ^= t;
		}
	}

	/// <summary><c>bitonic_sort32</c>: ascending by key, carrying the t-vectors.</summary>
	private void BitonicSort32(IbzCt[] key, int[][] tv) {
		for (int idx = 0; idx < MK_N_TOTAL; idx++) {
			ct.SetBoundCt(key[idx], mkKeyBits);
		}
		for (int k = 2; k <= MK_N_TOTAL; k <<= 1) {
			for (int j = k >> 1; j > 0; j >>= 1) {
				for (int i = 0; i < MK_N_TOTAL; i++) {
					int l = i ^ j;
					if (l > i) {
						Cex(key, tv, i, l, (i & k) == 0);
					}
				}
			}
		}
	}

	/// <summary>
	/// <c>select_basis</c>: the first four sorted candidates that are independent of the ones before. Which test
	/// applies, whether a candidate is taken and where it goes are masks on the number of slots filled so far.
	/// </summary>
	private static void SelectBasis(int[][] tOut, int[][] sortedT) {
		for (int i = 0; i < 4; i++) {
			for (int c = 0; c < 4; c++) {
				tOut[i][c] = 0;
			}
		}
		int slotCount = 0;
		for (int idx = 0; idx < MK_N_TOTAL; idx++) {
			int v0 = sortedT[idx][0];
			int v1 = sortedT[idx][1];
			int v2 = sortedT[idx][2];
			int v3 = sortedT[idx][3];
			int m10 = tOut[0][0];
			int m11 = tOut[0][1];
			int m12 = tOut[0][2];
			int m13 = tOut[0][3];
			int T01 = m10 * v1 - m11 * v0;
			int T02 = m10 * v2 - m12 * v0;
			int T03 = m10 * v3 - m13 * v0;
			int T12 = m11 * v2 - m12 * v1;
			int T13 = m11 * v3 - m13 * v1;
			int T23 = m12 * v3 - m13 * v2;
			int test1 = (int)MpCt.NonZero64(T01 | T02 | T03 | T12 | T13 | T23);
			int m20 = tOut[1][0];
			int m21 = tOut[1][1];
			int m22 = tOut[1][2];
			int m23 = tOut[1][3];
			int M01 = m10 * m21 - m11 * m20;
			int M02 = m10 * m22 - m12 * m20;
			int M03 = m10 * m23 - m13 * m20;
			int M12 = m11 * m22 - m12 * m21;
			int M13 = m11 * m23 - m13 * m21;
			int M23 = m12 * m23 - m13 * m22;
			int S012 = v0 * M12 - v1 * M02 + v2 * M01;
			int S013 = v0 * M13 - v1 * M03 + v3 * M01;
			int S023 = v0 * M23 - v2 * M03 + v3 * M02;
			int S123 = v1 * M23 - v2 * M13 + v3 * M12;
			int test2 = (int)MpCt.NonZero64(S012 | S013 | S023 | S123);
			int m30 = tOut[2][0];
			int m31 = tOut[2][1];
			int m32 = tOut[2][2];
			int m33 = tOut[2][3];
			int C012 = m30 * M12 - m31 * M02 + m32 * M01;
			int C013 = m30 * M13 - m31 * M03 + m33 * M01;
			int C023 = m30 * M23 - m32 * M03 + m33 * M02;
			int C123 = m31 * M23 - m32 * M13 + m33 * M12;
			int det4 = v3 * C012 - v2 * C013 + v1 * C023 - v0 * C123;
			int test3 = (int)MpCt.NonZero64(det4);
			int eq0 = Eq(slotCount, 0);
			int eq1 = Eq(slotCount, 1);
			int eq2 = Eq(slotCount, 2);
			int eq3 = Eq(slotCount, 3);
			int curTest = MpCt.Select32(eq0, 1, MpCt.Select32(eq1, test1, MpCt.Select32(eq2, test2, MpCt.Select32(eq3, test3, 0))));
			int room = MpCt.LtI32(slotCount, 4);
			int accept = room & curTest;
			for (int dest = 0; dest < 4; dest++) {
				int m = -(accept & Eq(slotCount, dest));
				for (int c = 0; c < 4; c++) {
					tOut[dest][c] = (sortedT[idx][c] & m) | (tOut[dest][c] & ~m);
				}
			}
			slotCount += accept;
		}
	}

	/// <summary>1 if a == b, else 0.</summary>
	private static int Eq(int a, int b) {
		return (int)(MpCt.NonZero64(a ^ b) ^ 1);
	}

	/// <summary><c>ct_mk_invert_transpose_int</c>: V = (T^-1)^T for the small unimodular T.</summary>
	private static void MkInvertTransposeInt(long[][] V, int[][] T) {
		long[][] U = Arrays.New<long>(4, 4);
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				U[i][j] = T[i][j];
			}
		}
		long m01 = U[0][0] * U[1][1] - U[0][1] * U[1][0];
		long m02 = U[0][0] * U[1][2] - U[0][2] * U[1][0];
		long m03 = U[0][0] * U[1][3] - U[0][3] * U[1][0];
		long m12 = U[0][1] * U[1][2] - U[0][2] * U[1][1];
		long m13 = U[0][1] * U[1][3] - U[0][3] * U[1][1];
		long m23 = U[0][2] * U[1][3] - U[0][3] * U[1][2];
		long n01 = U[2][0] * U[3][1] - U[2][1] * U[3][0];
		long n02 = U[2][0] * U[3][2] - U[2][2] * U[3][0];
		long n03 = U[2][0] * U[3][3] - U[2][3] * U[3][0];
		long n12 = U[2][1] * U[3][2] - U[2][2] * U[3][1];
		long n13 = U[2][1] * U[3][3] - U[2][3] * U[3][1];
		long n23 = U[2][2] * U[3][3] - U[2][3] * U[3][2];
		long[][] C = Arrays.New<long>(4, 4);
		C[0][0] = (U[1][1] * n23 - U[1][2] * n13 + U[1][3] * n12);
		C[0][1] = -(U[1][0] * n23 - U[1][2] * n03 + U[1][3] * n02);
		C[0][2] = (U[1][0] * n13 - U[1][1] * n03 + U[1][3] * n01);
		C[0][3] = -(U[1][0] * n12 - U[1][1] * n02 + U[1][2] * n01);
		C[1][0] = -(U[0][1] * n23 - U[0][2] * n13 + U[0][3] * n12);
		C[1][1] = (U[0][0] * n23 - U[0][2] * n03 + U[0][3] * n02);
		C[1][2] = -(U[0][0] * n13 - U[0][1] * n03 + U[0][3] * n01);
		C[1][3] = (U[0][0] * n12 - U[0][1] * n02 + U[0][2] * n01);
		C[2][0] = (U[3][1] * m23 - U[3][2] * m13 + U[3][3] * m12);
		C[2][1] = -(U[3][0] * m23 - U[3][2] * m03 + U[3][3] * m02);
		C[2][2] = (U[3][0] * m13 - U[3][1] * m03 + U[3][3] * m01);
		C[2][3] = -(U[3][0] * m12 - U[3][1] * m02 + U[3][2] * m01);
		C[3][0] = -(U[2][1] * m23 - U[2][2] * m13 + U[2][3] * m12);
		C[3][1] = (U[2][0] * m23 - U[2][2] * m03 + U[2][3] * m02);
		C[3][2] = -(U[2][0] * m13 - U[2][1] * m03 + U[2][3] * m01);
		C[3][3] = (U[2][0] * m12 - U[2][1] * m02 + U[2][2] * m01);
		long detU = 0;
		for (int j = 0; j < 4; j++) {
			detU += U[0][j] * C[0][j];
		}
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				V[i][j] = C[i][j] * detU;
			}
		}
	}

	/// <summary>
	/// <c>ct_mk_canonicalize_T</c>: make &lt;T[0], T[i]&gt; &gt;= 0 for i = 1, 2, 3, negating T[i] by a mask.
	/// </summary>
	private void MkCanonicalizeT(int[][] T, IbzCt[][] G) {
		for (int i = 1; i < 4; i++) {
			IbzCt ip = ct.NewIbz();
			MkEvalInner(ip, G, T[0], T[i]);
			int neg = (int)(~MpCt.IsPositive(ip));
			for (int c = 0; c < 4; c++) {
				T[i][c] = ((sbyte)((byte)(-T[i][c])) & neg) | (T[i][c] & ~neg);
			}
		}
	}

	/// <summary>
	/// <c>ct_minkowski_reduce</c>: the candidates sorted and selected, and Ainv_total = Ainv * T^-1.
	/// </summary>
	private void MinkowskiReduce(int[][] T, IbzCt[][] ainvTotal, IbzCt[][] G, LllDim4.Ldl st, int P) {
		IbzCt[] key = ct.Vec(MK_N_TOTAL);
		int[][] tv = Arrays.New<int>(MK_N_TOTAL, 4);
		GenCandidates(key, tv, G, st, P);
		BitonicSort32(key, tv);
		SelectBasis(T, tv);
		MkCanonicalizeT(T, G);
		long[][] V = Arrays.New<long>(4, 4);
		MkInvertTransposeInt(V, T);
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				IbzCt acc = ct.NewIbz();
				ct.Set(acc, 0, 2);
				ct.SetBoundCt(acc, mkAtotalBits);
				for (int c = 0; c < 4; c++) {
					IbzCt term = ct.NewIbz();
					ct.MulByIntAndSetBound(term, st.Ainv[i][c], (int)V[j][c], mkAtotalBits);
					ct.Add(acc, acc, term);
					ct.SetBoundCt(acc, mkAtotalBits);
				}
				MpCt.Copy(ainvTotal[i][j], acc);
			}
		}
	}

	// ---- lll_dim4.c part 5: the entry point -------------------------------------------------------------------------
	/// <summary>
	/// <c>quat_lll_dual_reduce_ideal</c>: for a product of O0-ideals in inert HNF (not an O0-ideal itself), a basis
	/// whose reversed dual is Minkowski-reduced (reduced = hnf * Ainv, det Ainv = +-1) and the approximate dual Gram
	/// diagonal in the same reversed order, scaled by (2N)^2 p.
	/// </summary>
	internal void DualReduceIdeal(QuatLattice reduced, Ibz[] gramDiag, Ibz[][] Ainv, QuatLattice hnf, Ibz algP) {
		object enclosing = MpCt.OpenArena();
		try {
			DualReduceIdealImpl(reduced, gramDiag, Ainv, hnf, algP);
		}
		finally {
			MpCt.CloseArena(enclosing);
		}
	}

	private void DualReduceIdealImpl(QuatLattice reduced, Ibz[] gramDiag, Ibz[][] Ainv, QuatLattice hnf, Ibz algP) {
		int P = cfg.fpPBits;
		int hb = cfg.quatHnfBits;
		IbzCt[][] hnfBasis = ct.Mat(4, 4);
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < 4; c++) {
				hnfBasis[r][c].Set(hnf.basis[r][c]);
			}
		}
		IbzCt twoN = ct.NewIbz();
		IbzCt B = ct.NewIbz();
		IbzCt C = ct.NewIbz();
		IbzCt Dq = ct.NewIbz();
		IbzCt E = ct.NewIbz();
		IbzCt p = ct.NewIbz();
		MpCt.Copy(twoN, hnfBasis[0][0]);
		ct.SetBoundCt(twoN, hb);
		p.Set(algP);
		ct.SetBoundCt(p, hb);
		IbzCt[][] aout = ct.Mat(4, 4);
		LllDim4.Ldl st = new LllDim4.Ldl(ct);
		int[][] T = Arrays.New<int>(4, 4);
		IbzCt[][] ainvTotal = ct.Mat(4, 4);
		IbzCt[][] G = ct.Mat(4, 4);
		MpCt.Copy(E, hnfBasis[0][2]);
		ct.SetBoundCt(E, hb);
		MpCt.Copy(Dq, hnfBasis[0][3]);
		ct.SetBoundCt(Dq, hb);
		MpCt.Copy(C, hnfBasis[1][2]);
		ct.SetBoundCt(C, hb);
		MpCt.Copy(B, hnfBasis[1][3]);
		ct.SetBoundCt(B, hb);
		// lll_dim4_qlapoty_reduce
		LdlInitDual(st, twoN, B, C, Dq, E, p, P);
		LllTour4(st, P);
		MinkowskiReduce(T, ainvTotal, G, st, P);
		for (int i = 0; i < 4; i++) {
			for (int c = 0; c < 4; c++) {
				MpCt.Copy(aout[i][3 - c], ainvTotal[QUAT_SIGMA[i]][c]);
				ct.SetBoundCt(aout[i][3 - c], cfg.quatAinvOutBits);
			}
		}
		IbzCt[][] bout = ct.Mat(4, 4);
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < 4; c++) {
				IbzCt acc = ct.NewIbz();
				ct.Set(acc, 0, 2);
				ct.SetBoundCt(acc, cfg.quatBasisBits);
				for (int m = 0; m < 4; m++) {
					IbzCt hm = ct.NewIbz();
					IbzCt term = ct.NewIbz();
					MpCt.Copy(hm, hnfBasis[r][m]);
					ct.SetBoundCt(hm, hb);
					ct.Mul(term, hm, aout[m][c]);
					ct.Add(acc, acc, term);
					ct.SetBoundCt(acc, cfg.quatBasisBits);
				}
				MpCt.Copy(bout[r][c], acc);
			}
		}
		for (int i = 0; i < 4; i++) {
			IbzCt nrm = ct.NewIbz();
			MkEvalNorm(nrm, G, T[i]);
			ct.SetBoundCt(nrm, cfg.quatGramBits);
			ct.Mul2exp(nrm, nrm, cfg.quatGramShift);
			nrm.CopyTo(gramDiag[3 - i]);
		}
		reduced.denom.v = hnf.denom.v;
		reduced.denom.bitlen = hnf.denom.bitlen;
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < 4; c++) {
				bout[r][c].CopyTo(reduced.basis[r][c]);
				aout[r][c].CopyTo(Ainv[r][c]);
			}
		}
	}
}
