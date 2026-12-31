namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// The rank-2 lattice reductions: port of <c>src/quaternion/ref/lvlx/lll/lehmer_xgcd.c</c> (over Z: the short basis of
/// qlapoty's 2-dimensional lattice and Cornacchia's sum of two squares) and <c>lll/gaussian_xgcd.c</c> (over Z[i]:
/// the reduced basis of an O0-ideal).
/// </summary>
/// <remarks>
/// <para>
/// Both are Lehmer-style: a window of the leading bits of the entries is reduced with machine words, and the resulting
/// small unimodular transform is applied to the full-size entries, for a number of rounds fixed by the bounds of
/// <see cref="LllConfig"/>. Which reduced basis comes out depends on every detail of the windows and of the word arithmetic,
/// so both are ported operation by operation: 64-bit words are <c>long</c>, unsigned where the C type is unsigned,
/// and 32-bit words <c>int</c>, wrapping as in C (shift counts too: Java masks them as the hardware does).
/// </para>
/// <para>
/// As in C the reductions run in constant time: the integers are <see cref="IbzCt"/> cells under <see cref="MpCt"/>, whose sizes
/// are fixed by public bounds; the window offsets and shifts derived from the bit sizes of secret entries go through
/// the masked extraction and shifts of <see cref="MpCt"/>; and every decision on a secret word - a swap, a stop, a choice of
/// shift - is a mask, never a branch. The entry points convert from and to <see cref="Ibz"/>, which is not constant time:
/// the conversion takes time that depends on the size of the values.
/// </para>
/// </remarks>
internal sealed partial class LllDim2 {
	private const int DIM2_THRESHOLD = LllConfig.DIM2_THRESHOLD;

	private const int DIM2_W = LllConfig.DIM2_W;

	private const int DIM2I_THRESHOLD = LllConfig.DIM2I_THRESHOLD;

	private const int DIM2I_W = LllConfig.DIM2I_W;

	private const int DIM2I_UP_SHIFT = LllConfig.DIM2I_UP_SHIFT;

	private const int DIM2I_INNER_ITS = LllConfig.DIM2I_INNER_ITS;

	private readonly MpCt ct;

	private readonly LllConfig cfg;

	/// <summary><c>QUATALG_PINFTY.p</c>.</summary>
	private readonly IbzCt p;

	/// <summary>floor(sqrt(p)) with its table bound, the weight of the second Z[i] coordinate.</summary>
	private readonly IbzCt sqrtP;

	internal LllDim2(int maxBits, LllConfig cfg, Ibz p, Ibz sqrtP) {
		this.ct = new MpCt(maxBits);
		this.cfg = cfg;
		this.p = IbzCt.From(p, this.ct.nlimbs);
		this.sqrtP = IbzCt.From(sqrtP, this.ct.nlimbs);
	}

	// ---- machine-word helpers (mp_ct.h) ------------------------------------------------------------------------
	/// <summary>1 if x == 0, else 0.</summary>
	private static long IsZero(long x) {
		return MpCt.NonZero64(x) ^ 1;
	}

	/// <summary>ct_swap_u64 / ct_swap_i64 on a two-element array: swaps v[i] and v[j] when mask is all ones.</summary>
	private static void SwapWords(long mask, long[] v, int i, int j) {
		long t = (v[i] ^ v[j]) & mask;
		v[i] ^= t;
		v[j] ^= t;
	}

	/// <summary>ct_swap_i32: swaps v[i] and v[j] when mask is all ones.</summary>
	private static void SwapInts(int mask, int[] v, int i, int j) {
		int t = (v[i] ^ v[j]) & mask;
		v[i] ^= t;
		v[j] ^= t;
	}

	// ---- lehmer_xgcd.c -----------------------------------------------------------------------------------------
	/// <summary>
	/// <c>partial_xgcd_msb</c>: the Euclid steps on the leading words a, b, into M = {m00, m01, m10, m11}.
	/// </summary>
	private static void PartialXgcdMsb(long a, long b, long sqrta, int[] M, long swap) {
		int u00 = 1;
		int u01 = 0;
		int u10 = 0;
		int u11 = 1;
		long valid = -1L;
		long globalSwap = MpCt.Mask64(swap);
		for (int i = 0; i < DIM2_THRESHOLD + 1; i++) {
			// 1. either is zero
			valid &= ~MpCt.Mask64(IsZero(a) | IsZero(b));
			// 2. conditional swap
			long swapMask = -MpCt.LtU64(a, b) & valid;
			valid &= ~swapMask | globalSwap;
			long actualSwap = swapMask & globalSwap;
			long t = (a ^ b) & actualSwap;
			a ^= t;
			b ^= t;
			int am = (int)actualSwap;
			int ti = (u00 ^ u10) & am;
			u00 ^= ti;
			u10 ^= ti;
			ti = (u01 ^ u11) & am;
			u01 ^= ti;
			u11 ^= ti;
			// 3. global stopping condition
			valid &= ~(-MpCt.LtU64(b, sqrta));
			// 4. local stopping condition
			int lza = MpCt.Clz64(a | 1);
			int lzb = MpCt.Clz64(b | 1);
			valid &= ~MpCt.Mask64(MpCt.LtI32(DIM2_THRESHOLD, lza) | MpCt.LtI32(DIM2_THRESHOLD, lzb));
			// 5. shift
			int k = (lzb - lza) & (int)valid;
			long bShifted = b << k;
			k -= (int)(1 & -MpCt.LtU64(a, bShifted));
			k &= (int)valid;
			// 6. update
			a -= (b << k) & valid;
			u00 -= (u10 << k) & (int)valid;
			u01 -= (u11 << k) & (int)valid;
		}
		M[0] = u00;
		M[1] = u01;
		M[2] = u10;
		M[3] = u11;
	}

	/// <summary><c>lg_window_u64</c>: x / 2^off as a word, for off of either sign.</summary>
	private static long WindowU64(IbzCt x, int off) {
		return MpCt.ExtractU64(x, MpCt.Max0(off)) << MpCt.Max0(-off);
	}

	/// <summary><c>lg_window_i64</c>.</summary>
	private static long WindowI64(IbzCt x, int off) {
		return MpCt.ExtractI64(x, MpCt.Max0(off)) << MpCt.Max0(-off);
	}

	/// <summary>
	/// <c>ct_apply_matrix</c>: (A, B) = (m00 A + m01 (B &lt;&lt; extra), m11 B + m10 A); extra is secret.
	/// </summary>
	private void ApplyMatrix(IbzCt A, IbzCt B, int[] M, int extraShift, IbzCt T1, IbzCt T2, int detBits) {
		int wbits = LllConfig.Dim2WorkBits(detBits);
		int vbits = LllConfig.Dim2ValBits(detBits);
		ct.MulByIntAndSetBound(T1, A, M[2], wbits);
		ct.CtShl(T2, B, extraShift, LllConfig.Dim2ShiftMax(detBits), wbits);
		ct.MulByIntAndSetBound(T2, T2, M[1], wbits);
		ct.MulByIntAndSetBound(A, A, M[0], wbits);
		ct.AddAndSetBound(A, A, T2, vbits);
		ct.MulByIntAndSetBound(B, B, M[3], wbits);
		ct.AddAndSetBound(B, B, T1, vbits);
	}

	/// <summary><c>ct_size_reduce</c>: A += mu (B &lt;&lt; extra).</summary>
	private void SizeReduce(IbzCt A, IbzCt B, int mu, int extraShift, IbzCt T1, int detBits) {
		ct.CtShl(T1, B, extraShift, LllConfig.Dim2ShiftMax(detBits), LllConfig.Dim2WorkBits(detBits));
		ct.MulByIntAndSetBound(T1, T1, mu, LllConfig.Dim2WorkBits(detBits));
		ct.AddAndSetBound(A, A, T1, LllConfig.Dim2ValBits(detBits));
	}

	/// <summary>A, C negated when A &lt; 0, then B, D when B &lt; 0: back to A &gt;= 0, B &gt;= 0.</summary>
	private static void NormaliseSigns(IbzCt AA, IbzCt BB, IbzCt CC, IbzCt DD) {
		long negA = ~MpCt.IsPositive(AA);
		MpCt.Cneg(AA, AA, negA);
		MpCt.Cneg(CC, CC, negA);
		long negB = ~MpCt.IsPositive(BB);
		MpCt.Cneg(BB, BB, negB);
		MpCt.Cneg(DD, DD, negB);
	}

	/// <summary>
	/// <c>partial_xgcd_lehmer</c>: on [[A, B], [C, D]] in HNF shape, A, B &gt;= 0, C = 0, D &gt; 0, det &lt;=
	/// 2^det_bits.
	/// </summary>
	private void PartialXgcdLehmer(IbzCt AA, IbzCt BB, IbzCt CC, IbzCt DD, int outerIters, int detBits) {
		int[] M = new int[4];
		IbzCt TT1 = ct.NewIbz();
		IbzCt TT2 = ct.NewIbz();
		IbzCt det = ct.NewIbz();
		ct.Mul(det, AA, DD);
		ct.SetBoundCt(det, LllConfig.Dim2ValBits(detBits));
		int ba = MpCt.BitsizeCt(det);
		int shift2k = (ba - DIM2_THRESHOLD) & ~1;
		int shiftK = shift2k >> 1;
		int aTrunc = (int)WindowU64(det, shift2k);
		long sqrtaTrunc = MpCt.Isqrt32(aTrunc);
		for (int i = 0; i < outerIters; i++) {
			// 1. swap if A < B
			IbzCt diff = ct.NewIbz();
			ct.Sub(diff, AA, BB);
			long borrow = ~MpCt.IsPositive(diff);
			ct.Cswap(AA, BB, borrow);
			ct.Cswap(CC, DD, borrow);
			// 2. shifts
			int bitsA = MpCt.BitsizeCt(AA);
			int bitsB = MpCt.BitsizeCt(BB);
			int rho = bitsA - bitsB + 1;
			int bitsFromA = bitsA - DIM2_W;
			int largeDiff = 1 - MpCt.LtI32(rho, DIM2_THRESHOLD);
			int bitsFromB = MpCt.Select32(largeDiff, bitsB - (DIM2_W - DIM2_THRESHOLD + 1), bitsFromA);
			int extraShift = MpCt.Select32(largeDiff, rho - DIM2_THRESHOLD, 0);
			// 3. leading words
			long pa = WindowU64(AA, bitsFromA);
			long pb = WindowU64(BB, bitsFromB);
			// 4. sqrt(a) >> bits_from_b
			int diffSh = bitsFromB - shiftK;
			int shiftRight = MpCt.Min32(16, MpCt.Max0(diffSh));
			long psqrta = sqrtaTrunc >> shiftRight;
			int far = MpCt.LtI32(diffSh, -47);
			// diff_sh <= -48
			int shiftLeft = MpCt.Select32(far, 0, MpCt.Max0(-diffSh));
			psqrta <<= shiftLeft;
			psqrta |= -(long)far;
			// 5. Euclid on the leading words
			PartialXgcdMsb(pa, pb, psqrta, M, 1 - largeDiff);
			// 6. apply
			ApplyMatrix(AA, BB, M, extraShift, TT1, TT2, detBits);
			ApplyMatrix(CC, DD, M, extraShift, TT1, TT2, detBits);
			// 7. back to A >= 0, B >= 0
			NormaliseSigns(AA, BB, CC, DD);
		}
	}

	/// <summary>
	/// <c>sizered_msb</c>: k with v2 - k v1 size-reduced, from the leading words of v2 = (a, c) and v1 = (b, d).
	/// </summary>
	private static int SizeredMsb(long a, long b, long c, long d) {
		int v1Shift = MpCt.Min32(MpCt.Clz64(b | 1) - 1, MpCt.Clrsb64(d | 1));
		long bShifted = b << v1Shift;
		long dShifted = d << v1Shift;
		long num = (MpCt.MulHigh(a, bShifted) >> 1) + (MpCt.MulHigh(c, dShifted) >> 1);
		long denom = (MpCt.MulHigh(b, bShifted) >> 1) + (MpCt.MulHigh(d, dShifted) >> 1);
		long numSign = (num >> 63) & 1;
		long numAbs = MpCt.Abs64(num);
		long kAbs = MpCt.DivUnsignedNonzero(2 * numAbs + denom, 2 * denom);
		long m = -numSign;
		long k = (kAbs ^ m) + numSign;
		return -(int)k;
	}

	/// <summary><c>sizered_lehmer</c>: size-reduce v2 = (A, C) by v1 = (B, D), in outer_iters rounds.</summary>
	private void SizeredLehmer(IbzCt AA, IbzCt BB, IbzCt CC, IbzCt DD, int outerIters, int detBits) {
		IbzCt TT1 = ct.NewIbz();
		for (int i = 0; i < outerIters; i++) {
			int bitsA = MpCt.BitsizeCt(AA);
			int bitsB = MpCt.BitsizeCt(BB);
			int bitsC = MpCt.BitsizeCt(CC);
			int bitsD = MpCt.BitsizeCt(DD);
			int bitsV1 = MpCt.Max32(bitsB, bitsD);
			int bitsV2 = MpCt.Max32(bitsA, bitsC);
			int bitsMax = MpCt.Max32(bitsV1, bitsV2);
			int rho = bitsMax - bitsV1 + 1;
			int bitsFromV2 = bitsMax - DIM2_W;
			int largeDiff = 1 - MpCt.LtI32(rho, DIM2_THRESHOLD);
			int bitsFromV1 = MpCt.Select32(largeDiff, bitsV1 - (DIM2_W - DIM2_THRESHOLD + 1), bitsFromV2);
			int extraShift = MpCt.Select32(largeDiff, rho - DIM2_THRESHOLD, 0);
			long pa = WindowU64(AA, bitsFromV2);
			long pb = WindowU64(BB, bitsFromV1);
			long pc = WindowI64(CC, bitsFromV2);
			long pd = WindowI64(DD, bitsFromV1);
			int mu = SizeredMsb(pa, pb, pc, pd);
			SizeReduce(AA, BB, mu, extraShift, TT1, detBits);
			SizeReduce(CC, DD, mu, extraShift, TT1, detBits);
			NormaliseSigns(AA, BB, CC, DD);
		}
	}

	/// <summary>
	/// <c>quat_lll_dim2_short_basis</c>: a Lagrange-Gauss reduced basis (columns, the shorter first) of the lattice
	/// with basis [[A/g, 0], [B, g]] of determinant at most 2^det_bits. reduced may be basis.
	/// </summary>
	internal void ShortBasis(Ibz[][] reduced, Ibz[][] basis, int detBits) {
		object enclosing = MpCt.OpenArena();
		try {
			ShortBasisImpl(reduced, basis, detBits);
		}
		finally {
			MpCt.CloseArena(enclosing);
		}
	}

	private void ShortBasisImpl(Ibz[][] reduced, Ibz[][] basis, int detBits) {
		int outerIters = LllConfig.Dim2OuterIts(detBits);
		IbzCt[][] r = ct.Mat(2, 2);
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				r[i][j].Set(basis[i][j]);
				ct.SetBoundCt(r[i][j], LllConfig.Dim2ValBits(detBits));
			}
		}
		PartialXgcdLehmer(r[0][0], r[0][1], r[1][0], r[1][1], outerIters, detBits);
		SizeredLehmer(r[0][0], r[0][1], r[1][0], r[1][1], outerIters, detBits);
		SizeredLehmer(r[0][1], r[0][0], r[1][1], r[1][0], 1, detBits);
		// swap on the norms
		int bitsA = MpCt.BitsizeCt(r[0][0]);
		int bitsB = MpCt.BitsizeCt(r[0][1]);
		int bitsC = MpCt.BitsizeCt(r[1][0]);
		int bitsD = MpCt.BitsizeCt(r[1][1]);
		int bitsV1 = MpCt.Max32(bitsB, bitsD);
		int bitsV2 = MpCt.Max32(bitsA, bitsC);
		int bitsMax = MpCt.Max32(bitsV1, bitsV2);
		int bitsFromVecs = MpCt.Select32(1 - MpCt.LtI32(bitsMax, DIM2_W), bitsMax - DIM2_W, 0);
		long pa = MpCt.ExtractI64(r[0][0], bitsFromVecs);
		long pb = MpCt.ExtractI64(r[0][1], bitsFromVecs);
		long pc = MpCt.ExtractI64(r[1][0], bitsFromVecs);
		long pd = MpCt.ExtractI64(r[1][1], bitsFromVecs);
		int up = MpCt.Max0(DIM2_W - 1 - bitsMax);
		pa <<= up;
		pb <<= up;
		pc <<= up;
		pd <<= up;
		long normV1 = MpCt.SqrHigh(pa) + MpCt.SqrHigh(pc);
		long normV2 = MpCt.SqrHigh(pb) + MpCt.SqrHigh(pd);
		long swap = -MpCt.LtU64(normV2, normV1);
		ct.Cswap(r[0][0], r[0][1], swap);
		ct.Cswap(r[1][0], r[1][1], swap);
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				r[i][j].CopyTo(reduced[i][j]);
			}
		}
	}

	/// <summary>
	/// <c>quat_lll_dim2_sumofsquares</c>: x^2 + y^2 = p for a prime p and r^2 = -1 mod p, 0 &lt; r &lt; p, from the
	/// reduction of [[p, r], [0, 1]].
	/// </summary>
	internal void SumOfSquares(Ibz x, Ibz y, Ibz pr, Ibz r) {
		object enclosing = MpCt.OpenArena();
		try {
			SumOfSquaresImpl(x, y, pr, r);
		}
		finally {
			MpCt.CloseArena(enclosing);
		}
	}

	private void SumOfSquaresImpl(Ibz x, Ibz y, Ibz pr, Ibz r) {
		int detBits = JavaMath.Max(pr.bitlen, r.bitlen);
		int outerIters = LllConfig.Dim2OuterIts(detBits);
		int vbits = LllConfig.Dim2ValBits(detBits);
		IbzCt[][] basis = ct.Mat(2, 2);
		basis[0][0].Set(pr);
		basis[0][1].Set(r);
		ct.SetBoundCt(basis[0][0], vbits);
		ct.SetBoundCt(basis[0][1], vbits);
		ct.Set(basis[1][0], 0, 2);
		ct.Set(basis[1][1], 1, 2);
		ct.SetBoundCt(basis[1][0], vbits);
		ct.SetBoundCt(basis[1][1], vbits);
		PartialXgcdLehmer(basis[0][0], basis[0][1], basis[1][0], basis[1][1], outerIters, detBits);
		IbzCt t = ct.NewIbz();
		MpCt.Abs(t, basis[0][1]);
		t.CopyTo(x);
		MpCt.Abs(t, basis[1][1]);
		t.CopyTo(y);
	}

	// ---- gaussian_xgcd.c ---------------------------------------------------------------------------------------
	/// <summary>
	/// <c>ct_complex_mul_si</c>: res = A * (sre + i sim), each part truncated to wbits. res may be A.
	/// </summary>
	private void ComplexMulSi(IbzCt[] res, IbzCt[] A, int sre, int sim, int wbits) {
		IbzCt t1 = ct.NewIbz();
		IbzCt t2 = ct.NewIbz();
		IbzCt resRe = ct.NewIbz();
		ct.MulByIntAndSetBound(t1, A[0], sre, wbits);
		ct.MulByIntAndSetBound(t2, A[1], -sim, wbits);
		ct.AddAndSetBound(resRe, t1, t2, wbits);
		ct.MulByIntAndSetBound(t1, A[0], sim, wbits);
		ct.MulByIntAndSetBound(t2, A[1], sre, wbits);
		ct.AddAndSetBound(res[1], t1, t2, wbits);
		MpCt.Copy(res[0], resRe);
	}

	/// <summary><c>ct_complex_shift_left</c>: by a secret shift.</summary>
	private void ComplexShiftLeft(IbzCt[] res, IbzCt[] A, int extraShift, int maxShift, int wbits) {
		ct.CtShl(res[0], A[0], extraShift, maxShift, wbits);
		ct.CtShl(res[1], A[1], extraShift, maxShift, wbits);
	}

	/// <summary><c>ct_complex_add</c>.</summary>
	private void ComplexAdd(IbzCt[] res, IbzCt[] A, IbzCt[] B, int vbits) {
		ct.AddAndSetBound(res[0], A[0], B[0], vbits);
		ct.AddAndSetBound(res[1], A[1], B[1], vbits);
	}

	/// <summary><c>ct_complex_sizeinbase_2</c>.</summary>
	private static int ComplexSizeInBase2(IbzCt[] A) {
		return MpCt.Max32(MpCt.BitsizeCt(A[0]), MpCt.BitsizeCt(A[1]));
	}

	/// <summary><c>ct_complex_cond_swap</c>: swaps A and B when mask is all ones.</summary>
	private void ComplexCondSwap(long mask, IbzCt[] A, IbzCt[] B) {
		ct.Cswap(A[0], B[0], mask);
		ct.Cswap(A[1], B[1], mask);
	}

	/// <summary><c>ct_norm64_approx</c>: N(a) / 2^64.</summary>
	private static long Norm64Approx(long re, long im) {
		return MpCt.SqrHigh(re) + MpCt.SqrHigh(im);
	}

	/// <summary><c>ceil_log2_diff_u64</c>: ceil(log2(a) - log2(b)) for unsigned a, b (0 counts as 1).</summary>
	private static int CeilLog2DiffU64(long a, long b) {
		int clzA = MpCt.Clz64(a | 1);
		int clzB = MpCt.Clz64(b | 1);
		int d = clzB - clzA;
		int maskNeg = -(d >>> 31);
		int shiftB = d & ~maskNeg;
		int shiftA = (-d) & maskNeg;
		long shiftedB = b << shiftB;
		long shiftedA = a << shiftA;
		int cond = (int)((shiftedB - shiftedA) >>> 63);
		return d + cond;
	}

	/// <summary><c>round_ratio_62bit_ct</c>: round(A / B) for A / B in [-2, 2], halves towards zero.</summary>
	private static int RoundRatio62(long A, long B) {
		long maxAbs = MpCt.Abs64(A);
		long T1 = B >>> 1;
		long T2 = B + T1;
		int is1 = (int)MpCt.LtU64(T1, maxAbs);
		int is2 = (int)MpCt.LtU64(T2, maxAbs);
		int resAbs = is1 + is2;
		int signMask = (int)(A >> 63);
		return (resAbs ^ signMask) - signMask;
	}

	/// <summary>
	/// <c>LG_gaussian_inner</c>: Lagrange-Gauss steps over Z[i] on the leading words of v1 = (a, c), v2 = (b, d),
	/// into the Z[i] transform M = {m00re, m00im, m01re, m01im, m10re, m10im, m11re, m11im}.
	/// </summary>
	private static void LgGaussianInner(long[] @in, int[] M, long swap, int bitsFromV1In, int bitsFromV2In) {
		// a = (w[0], w[1]), b = (w[2], w[3]), c = (w[4], w[5]), d = (w[6], w[7])
		long[] w = new long[8];
		JavaSystem.Arraycopy(@in, 0, w, 0, 8);
		// u00 = (u[0], u[1]), u01 = (u[2], u[3]), u10 = (u[4], u[5]), u11 = (u[6], u[7])
		int[] u = new int[] { 1, 0, 0, 0, 0, 0, 1, 0 };
		// the shifted words a_base, b_base, c_base, d_base, in the order of w
		long[] @base = new long[8];
		long[] norms = new long[2];
		// base_shift_v1, base_shift_v2, bits_from_v1, bits_from_v2
		int[] sh = new int[4];
		sh[2] = bitsFromV1In;
		sh[3] = bitsFromV2In;
		long valid = -1L;
		long globalSwap = MpCt.Mask64(swap);
		int stopLimit = DIM2I_THRESHOLD + (64 - DIM2I_UP_SHIFT - DIM2I_W);
		for (int i = 0; i < DIM2I_INNER_ITS; i++) {
			// 1. local stopping condition
			int clzA = MpCt.Clz64(MpCt.Abs64(w[0]) | MpCt.Abs64(w[1]) | 1);
			int clzB = MpCt.Clz64(MpCt.Abs64(w[2]) | MpCt.Abs64(w[3]) | 1);
			int clzC = MpCt.Clz64(MpCt.Abs64(w[4]) | MpCt.Abs64(w[5]) | 1);
			int clzD = MpCt.Clz64(MpCt.Abs64(w[6]) | MpCt.Abs64(w[7]) | 1);
			sh[0] = MpCt.Max0(MpCt.Min32(clzA, clzC) - DIM2I_UP_SHIFT);
			sh[1] = MpCt.Max0(MpCt.Min32(clzB, clzD) - DIM2I_UP_SHIFT);
			long stopV1 = -(long)MpCt.LtI32(stopLimit, sh[0]) & -(long)MpCt.LtI32(0, sh[2]);
			long stopV2 = -(long)MpCt.LtI32(stopLimit, sh[1]) & -(long)MpCt.LtI32(0, sh[3]);
			valid &= ~(stopV1 | stopV2);
			// 2. base shifts
			@base[0] = w[0] << sh[0];
			@base[1] = w[1] << sh[0];
			@base[2] = w[2] << sh[1];
			@base[3] = w[3] << sh[1];
			@base[4] = w[4] << sh[0];
			@base[5] = w[5] << sh[0];
			@base[6] = w[6] << sh[1];
			@base[7] = w[7] << sh[1];
			norms[0] = Norm64Approx(@base[0], @base[1]) + Norm64Approx(@base[4], @base[5]);
			norms[1] = Norm64Approx(@base[2], @base[3]) + Norm64Approx(@base[6], @base[7]);
			// 3. conditional swap on the norms
			int baseShiftRel = sh[1] - sh[0];
			int v1Right = MpCt.Select32(MpCt.LtI32(baseShiftRel, 0), -2 * baseShiftRel, 0);
			int v2Right = MpCt.Select32(MpCt.LtI32(0, baseShiftRel), 2 * baseShiftRel, 0);
			long ltMask = -((MpCt.ShrSat64(norms[0], v1Right) - MpCt.ShrSat64(norms[1], v2Right)) >>> 63);
			long swapMask = ltMask & valid;
			valid &= ~swapMask | globalSwap;
			long actualSwap = swapMask & globalSwap;
			SwapWords(actualSwap, norms, 0, 1);
			SwapWords(actualSwap, w, 0, 2);
			SwapWords(actualSwap, w, 1, 3);
			SwapWords(actualSwap, w, 4, 6);
			SwapWords(actualSwap, w, 5, 7);
			SwapInts((int)actualSwap, u, 0, 4);
			SwapInts((int)actualSwap, u, 1, 5);
			SwapInts((int)actualSwap, u, 2, 6);
			SwapInts((int)actualSwap, u, 3, 7);
			SwapWords(actualSwap, @base, 0, 2);
			SwapWords(actualSwap, @base, 1, 3);
			SwapWords(actualSwap, @base, 4, 6);
			SwapWords(actualSwap, @base, 5, 7);
			SwapInts((int)actualSwap, sh, 0, 1);
			SwapInts((int)actualSwap, sh, 2, 3);
			// 4. X + iY = <v1, v2>, up to scaling
			baseShiftRel = sh[1] - sh[0];
			long X = MpCt.MulHigh(@base[0], @base[2]) + MpCt.MulHigh(@base[1], @base[3]) + MpCt.MulHigh(@base[4], @base[6]) + MpCt.MulHigh(@base[5], @base[7]);
			long Y = MpCt.MulHigh(@base[1], @base[2]) - MpCt.MulHigh(@base[0], @base[3]) + MpCt.MulHigh(@base[5], @base[6]) - MpCt.MulHigh(@base[4], @base[7]);
			long xAbs = MpCt.Abs64(X);
			long yAbs = MpCt.Abs64(Y);
			// 5. normalise to [-2, 2] x [-2, 2] i
			int s = CeilLog2DiffU64(MpCt.Select64(MpCt.LtU64(yAbs, xAbs), xAbs, yAbs), norms[1]) - 1;
			int k = MpCt.Select32(MpCt.LtI32(baseShiftRel + s, 0), 0, baseShiftRel + s);
			long bsRe = w[2] << k;
			long bsIm = w[3] << k;
			long dsRe = w[6] << k;
			long dsIm = w[7] << k;
			int shiftDiff = baseShiftRel - k;
			int shiftLeftX = shiftDiff & ~(shiftDiff >> 31);
			int shiftLeftNb = (-shiftDiff) & ~((-shiftDiff) >> 31);
			long xAdj = X << shiftLeftX;
			long yAdj = Y << shiftLeftX;
			long nbAdj = norms[1] << shiftLeftNb;
			// 6. rounding
			int xRound = RoundRatio62(xAdj, nbAdj);
			int yRound = RoundRatio62(yAdj, nbAdj);
			// 7. global stopping condition (q = 0)
			valid &= ~(-IsZero(xRound | yRound));
			// 8. update
			long bfRe = xRound * bsRe - yRound * bsIm;
			long bfIm = xRound * bsIm + yRound * bsRe;
			long dfRe = xRound * dsRe - yRound * dsIm;
			long dfIm = xRound * dsIm + yRound * dsRe;
			w[0] -= bfRe & valid;
			w[1] -= bfIm & valid;
			w[4] -= dfRe & valid;
			w[5] -= dfIm & valid;
			int u10sRe = u[4] << k;
			int u10sIm = u[5] << k;
			int u11sRe = u[6] << k;
			int u11sIm = u[7] << k;
			int t10Re = xRound * u10sRe - yRound * u10sIm;
			int t10Im = xRound * u10sIm + yRound * u10sRe;
			int t11Re = xRound * u11sRe - yRound * u11sIm;
			int t11Im = xRound * u11sIm + yRound * u11sRe;
			int vm = (int)valid;
			u[0] -= t10Re & vm;
			u[1] -= t10Im & vm;
			u[2] -= t11Re & vm;
			u[3] -= t11Im & vm;
		}
		JavaSystem.Arraycopy(u, 0, M, 0, 8);
	}

	/// <summary>
	/// <c>ct_apply_matrix_gaussian</c> with the Z[i] transform of <c>lgGaussianInner</c>; extra is secret.
	/// </summary>
	private void ApplyMatrixGaussian(IbzCt[] A, IbzCt[] B, int[] M, int extraShift, IbzCt[] T1, IbzCt[] T2, int inBits) {
		int wbits = LllConfig.Dim2WorkBits(inBits);
		int vbits = LllConfig.Dim2ValBits(inBits);
		ComplexMulSi(T1, A, M[4], M[5], wbits);
		ComplexShiftLeft(T2, B, extraShift, LllConfig.Dim2iShiftMax(inBits), wbits);
		ComplexMulSi(T2, T2, M[2], M[3], wbits);
		ComplexMulSi(A, A, M[0], M[1], wbits);
		ComplexAdd(A, A, T2, vbits);
		ComplexMulSi(B, B, M[6], M[7], wbits);
		ComplexAdd(B, B, T1, vbits);
	}

	/// <summary>
	/// <c>orient_canonical</c>: multiply key and the optional X, Y, Z by the unit of Z[i] (1, -1, i or -i) that makes
	/// Re(key), Im(key) &gt;= 0. Which of X, Y, Z are present is public.
	/// </summary>
	internal void OrientCanonical(IbzCt[] key, IbzCt[] X, IbzCt[] Y, IbzCt[] Z) {
		IbzCt[][] tgt = new IbzCt[][] { key, X, Y, Z };
		long negRe = ~MpCt.IsPositive(key[0]);
		long negIm = ~MpCt.IsPositive(key[1]);
		long swap = negRe ^ negIm;
		for (int t = 0; t < tgt.Length; t++) {
			if (tgt[t] == null) {
				continue;
			}
			ct.Cswap(tgt[t][0], tgt[t][1], swap);
			MpCt.Cneg(tgt[t][0], tgt[t][0], swap);
		}
		long neg = ~MpCt.IsPositive(key[0]) | ~MpCt.IsPositive(key[1]);
		for (int t = 0; t < tgt.Length; t++) {
			if (tgt[t] == null) {
				continue;
			}
			MpCt.Cneg(tgt[t][0], tgt[t][0], neg);
			MpCt.Cneg(tgt[t][1], tgt[t][1], neg);
		}
	}

	/// <summary>
	/// <c>lehmer_gaussian</c>: Lagrange-Gauss reduce ((AA, CC), (BB, DD)) over Z[i] in place, (EE, FF) riding along
	/// when present (a public choice); the result is ordered by norm with Re, Im of AA and BB non-negative.
	/// </summary>
	private void LehmerGaussian(IbzCt[] AA, IbzCt[] BB, IbzCt[] CC, IbzCt[] DD, IbzCt[] EE, IbzCt[] FF, int outerIters, int inBits) {
		int[] M = new int[8];
		long[] words = new long[8];
		IbzCt[] TT1 = ct.Vec(2);
		IbzCt[] TT2 = ct.Vec(2);
		int[] bits = new int[2];
		for (int i = 0; i < outerIters; i++) {
			// 1. rough swap on the sizes
			int bitsA = ComplexSizeInBase2(AA);
			int bitsB = ComplexSizeInBase2(BB);
			int bitsC = ComplexSizeInBase2(CC);
			int bitsD = ComplexSizeInBase2(DD);
			bits[0] = MpCt.Max32(bitsA, bitsC);
			bits[1] = MpCt.Max32(bitsB, bitsD);
			long swap = -(long)MpCt.LtI32(bits[0], bits[1]);
			ComplexCondSwap(swap, AA, BB);
			ComplexCondSwap(swap, CC, DD);
			if (EE != null) {
				ComplexCondSwap(swap, EE, FF);
			}
			SwapInts((int)swap, bits, 0, 1);
			int bitsV1 = bits[0];
			int bitsV2 = bits[1];
			// 2. leading-word windows
			int rho = bitsV1 - bitsV2 + 1;
			int bitsFromV1 = MpCt.Select32(1 - MpCt.LtI32(bitsV1, DIM2I_W), bitsV1 - DIM2I_W, 0);
			int largeDiff = 1 - MpCt.LtI32(rho, DIM2I_THRESHOLD);
			int bfv2Ideal = MpCt.Max0(bitsV2 - (DIM2I_W - DIM2I_THRESHOLD + 1));
			int bitsFromV2 = MpCt.Select32(largeDiff, bfv2Ideal, bitsFromV1);
			int extraShift = MpCt.Select32(largeDiff, rho - DIM2I_THRESHOLD, 0);
			words[0] = MpCt.ExtractI64(AA[0], bitsFromV1);
			words[1] = MpCt.ExtractI64(AA[1], bitsFromV1);
			words[2] = MpCt.ExtractI64(BB[0], bitsFromV2);
			words[3] = MpCt.ExtractI64(BB[1], bitsFromV2);
			words[4] = MpCt.ExtractI64(CC[0], bitsFromV1);
			words[5] = MpCt.ExtractI64(CC[1], bitsFromV1);
			words[6] = MpCt.ExtractI64(DD[0], bitsFromV2);
			words[7] = MpCt.ExtractI64(DD[1], bitsFromV2);
			// 3. inner reduction, applied to the full entries
			LgGaussianInner(words, M, 1 - largeDiff, bitsFromV1, bitsFromV2);
			ApplyMatrixGaussian(AA, BB, M, extraShift, TT1, TT2, inBits);
			ApplyMatrixGaussian(CC, DD, M, extraShift, TT1, TT2, inBits);
			if (EE != null) {
				ApplyMatrixGaussian(EE, FF, M, extraShift, TT1, TT2, inBits);
			}
		}
		// the kernel's last step leaves the larger vector in v1
		ComplexCondSwap(-1L, AA, BB);
		ComplexCondSwap(-1L, CC, DD);
		if (EE != null) {
			ComplexCondSwap(-1L, EE, FF);
		}
		OrientCanonical(AA, CC, EE, null);
		OrientCanonical(BB, DD, FF, null);
	}

	/// <summary>
	/// <c>ct_zi_hermitian</c>: h = conj(v1) w1 + p conj(v2) w2, every intermediate truncated to hbits.
	/// </summary>
	private void ZiHermitian(IbzCt[] h, IbzCt[] v1, IbzCt[] v2, IbzCt[] w1, IbzCt[] w2, int hbits) {
		IbzCt t1 = ct.NewIbz();
		IbzCt t2 = ct.NewIbz();
		IbzCt t3 = ct.NewIbz();
		IbzCt acc = ct.NewIbz();
		ct.Mul(t1, v2[0], w2[0]);
		ct.SetBoundCt(t1, hbits);
		ct.Mul(t2, v2[1], w2[1]);
		ct.SetBoundCt(t2, hbits);
		ct.AddAndSetBound(t3, t1, t2, hbits);
		ct.Mul(acc, t3, p);
		ct.SetBoundCt(acc, hbits);
		ct.Mul(t1, v1[0], w1[0]);
		ct.SetBoundCt(t1, hbits);
		ct.Mul(t2, v1[1], w1[1]);
		ct.SetBoundCt(t2, hbits);
		ct.AddAndSetBound(t3, t1, t2, hbits);
		ct.AddAndSetBound(h[0], t3, acc, hbits);
		ct.Mul(t1, v2[0], w2[1]);
		ct.SetBoundCt(t1, hbits);
		ct.Mul(t2, v2[1], w2[0]);
		ct.SetBoundCt(t2, hbits);
		ct.Sub(t3, t1, t2);
		ct.SetBoundCt(t3, hbits);
		ct.Mul(acc, t3, p);
		ct.SetBoundCt(acc, hbits);
		ct.Mul(t1, v1[0], w1[1]);
		ct.SetBoundCt(t1, hbits);
		ct.Mul(t2, v1[1], w1[0]);
		ct.SetBoundCt(t2, hbits);
		ct.Sub(t3, t1, t2);
		ct.SetBoundCt(t3, hbits);
		ct.AddAndSetBound(h[1], t3, acc, hbits);
	}

	/// <summary><c>ct_complex_from_rows</c>.</summary>
	private void ComplexFromRows(IbzCt[] @out, Ibz re, Ibz im, int wbits) {
		@out[0].Set(re);
		ct.SetBoundCt(@out[0], wbits);
		@out[1].Set(im);
		ct.SetBoundCt(@out[1], wbits);
	}

	/// <summary><c>ct_complex_set_bound</c>.</summary>
	private void ComplexSetBound(IbzCt[] a, int wbits) {
		ct.SetBoundCt(a[0], wbits);
		ct.SetBoundCt(a[1], wbits);
	}

	/// <summary><c>quat_write_zi_column_pair</c>: column c = (z1, z2), column c + 1 = i (z1, z2).</summary>
	private void WriteZiColumnPair(IbzCt[][] basis, int c, IbzCt[] z1, IbzCt[] z2, int wbits) {
		MpCt.Copy(basis[0][c], z1[0]);
		MpCt.Copy(basis[1][c], z1[1]);
		MpCt.Copy(basis[2][c], z2[0]);
		MpCt.Copy(basis[3][c], z2[1]);
		MpCt.Neg(basis[0][c + 1], z1[1]);
		MpCt.Copy(basis[1][c + 1], z1[0]);
		MpCt.Neg(basis[2][c + 1], z2[1]);
		MpCt.Copy(basis[3][c + 1], z2[0]);
		for (int r = 0; r < 4; r++) {
			ct.SetBoundCt(basis[r][c], wbits);
			ct.SetBoundCt(basis[r][c + 1], wbits);
		}
	}

	/// <summary>
	/// <c>quat_lll_reduce_O0_ideal</c>: the reduced basis v1, i v1, v2, i v2 of an O0-ideal in inert HNF (denominator
	/// 2) whose entries are below 2^bound, by a Lagrange-Gauss reduction over Z[i] of the norm |z1|^2 + s^2 |z2|^2,
	/// s = floor(sqrt(p)), with v2 oriented by its Hermitian product with v1.
	/// </summary>
	internal void ReduceO0Ideal(QuatLattice reduced, QuatLattice hnf, int bound) {
		object enclosing = MpCt.OpenArena();
		try {
			ReduceO0IdealImpl(reduced, hnf, bound);
		}
		finally {
			MpCt.CloseArena(enclosing);
		}
	}

	private void ReduceO0IdealImpl(QuatLattice reduced, QuatLattice hnf, int bound) {
		IbzCt s = sqrtP;
		int inBits = JavaMath.Max(bound, cfg.quatSqrtPBits + 1);
		int wbits = LllConfig.Dim2ValBits(inBits);
		int hbits = cfg.Dim2iHermBits(inBits);
		IbzCt[] AA = ct.Vec(2);
		IbzCt[] BB = ct.Vec(2);
		IbzCt[] CC = ct.Vec(2);
		IbzCt[] DD = ct.Vec(2);
		IbzCt[] EE = ct.Vec(2);
		IbzCt[] FF = ct.Vec(2);
		ComplexFromRows(AA, hnf.basis[0][0], hnf.basis[1][0], wbits);
		ComplexFromRows(EE, hnf.basis[2][0], hnf.basis[3][0], wbits);
		ComplexFromRows(BB, hnf.basis[0][2], hnf.basis[1][2], wbits);
		ComplexFromRows(FF, hnf.basis[2][2], hnf.basis[3][2], wbits);
		ct.Mul(CC[0], EE[0], s);
		ct.SetBoundCt(CC[0], wbits);
		ct.Mul(CC[1], EE[1], s);
		ct.SetBoundCt(CC[1], wbits);
		ct.Mul(DD[0], FF[0], s);
		ct.SetBoundCt(DD[0], wbits);
		ct.Mul(DD[1], FF[1], s);
		ct.SetBoundCt(DD[1], wbits);
		LehmerGaussian(AA, BB, CC, DD, EE, FF, cfg.Dim2iOuterIts(inBits), inBits);
		IbzCt[] H = ct.Vec(2);
		ZiHermitian(H, AA, EE, BB, FF, hbits);
		OrientCanonical(H, BB, DD, FF);
		ComplexSetBound(AA, wbits);
		ComplexSetBound(BB, wbits);
		ComplexSetBound(CC, wbits);
		ComplexSetBound(DD, wbits);
		ComplexSetBound(EE, wbits);
		ComplexSetBound(FF, wbits);
		IbzCt[][] @out = ct.Mat(4, 4);
		WriteZiColumnPair(@out, 0, AA, EE, wbits);
		WriteZiColumnPair(@out, 2, BB, FF, wbits);
		for (int r = 0; r < 4; r++) {
			for (int c = 0; c < 4; c++) {
				@out[r][c].CopyTo(reduced.basis[r][c]);
			}
		}
		reduced.denom.v = hnf.denom.v;
		reduced.denom.bitlen = hnf.denom.bitlen;
	}
}
