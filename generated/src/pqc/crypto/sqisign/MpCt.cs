namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// The integer operations of the constant-time lattice reductions on <see cref="IbzCt"/>: port of the <c>ibz_*</c> functions
/// of <c>src/mp/ref/lvlx/mp.c</c> that <c>src/quaternion/ref/lvlx/lll/</c> calls, and of the machine-word helpers of
/// <c>src/mp/ref/include/mp_ct.h</c>.
/// </summary>
/// <remarks>
/// As in C, each operation works on a number of limbs fixed by the bounds of its operands, which the reductions keep
/// public, and computes on the values without branching on them: carries and comparisons are formed by bit
/// arithmetic, selections and swaps by masks, and a secret shift goes through the staged, masked shifts of
/// <c>mp_shift_ct</c> / <c>mp_shl_ct</c>. Limbs are 64-bit, as in the C build whose bounds the reductions use, so
/// every truncation and wrap-around falls where it does in C. Branches test only bounds, limb indices and other
/// public values.
/// </remarks>
internal sealed partial class MpCt {
	private const long M32 = 0xFFFFFFFFL;

	/// <summary><c>IBZ_NLIMBS</c>.</summary>
	internal readonly int nlimbs;

	/// <summary><c>IBZ_MAX_BITS</c>.</summary>
	internal readonly int maxBits;

	internal MpCt(int maxBits) {
		this.maxBits = maxBits;
		this.nlimbs = maxBits >>> 6;
	}

	// the cells newIbz has made on this thread since the innermost open arena, or null when none is open
	private static readonly ThreadLocal<object> ARENA = new ThreadLocal<object>();

	internal IbzCt NewIbz() {
		IbzCt r = new IbzCt(nlimbs);
		List<object> arena = (List<object>)(object)ARENA.Get();
		if (arena != null) {
			arena.Add(r);
		}
		return r;
	}

	/// <summary>
	/// Starts recording the cells <c>newIbz</c> makes on this thread, which hold lattice values derived from the
	/// secret ideal while a reduction runs; returns the enclosing arena, to be passed to <c>closeArena</c>.
	/// </summary>
	internal static object OpenArena() {
		object enclosing = ARENA.Get();
		ARENA.Set(new ArrayList<object>());
		return enclosing;
	}

	/// <summary>
	/// Zeroes every cell recorded since the matching <c>openArena</c> and restores the enclosing arena.
	/// </summary>
	internal static void CloseArena(object enclosing) {
		List<object> arena = (List<object>)(object)ARENA.Get();
		if (arena != null) {
			for (int i = 0; i < arena.Size(); i++) {
				Arrays.Fill((ulong[])(object)(((IbzCt)arena.Get(i)).limbs), unchecked((ulong)(0L)));
			}
		}
		ARENA.Set(enclosing);
	}

	internal IbzCt[] Vec(int n) {
		IbzCt[] r = new IbzCt[n];
		for (int i = 0; i < n; i++) {
			r[i] = NewIbz();
		}
		return r;
	}

	internal IbzCt[][] Mat(int rows, int cols) {
		IbzCt[][] r = new IbzCt[rows][];
		for (int i = 0; i < rows; i++) {
			r[i] = Vec(cols);
		}
		return r;
	}

	/// <summary><c>NUM_LIMBS(bits)</c>.</summary>
	internal static int NumLimbs(int bits) {
		return (bits + 63) >>> 6;
	}

	// ---- machine words (mp_ct.h) ------------------------------------------------------------------------------------
	/// <summary>1 if x != 0, else 0.</summary>
	internal static long NonZero64(long x) {
		return (x | -x) >>> 63;
	}

	/// <summary>
	/// <c>ct_is_digit_lessthan</c> / <c>ct_is_u64_lessthan</c>: 1 if x &lt; y as unsigned 64-bit words, else 0.
	/// </summary>
	internal static long LtU64(long x, long y) {
		return (x ^ ((x ^ y) | ((x - y) ^ y))) >>> 63;
	}

	/// <summary>1 if a &lt; b as signed 32-bit integers, else 0.</summary>
	internal static int LtI32(int a, int b) {
		return (int)(((long)a - (long)b) >>> 63);
	}

	/// <summary><c>ct_mask</c>: all ones if c != 0, else 0.</summary>
	internal static long Mask64(long c) {
		return -NonZero64(c);
	}

	/// <summary><c>ct_select32</c>: a if cond is 1, b if cond is 0.</summary>
	internal static int Select32(int cond, int a, int b) {
		int m = -cond;
		return (a & m) | (b & ~m);
	}

	/// <summary><c>ct_select_u64</c>: a if cond is 1, b if cond is 0.</summary>
	internal static long Select64(long cond, long a, long b) {
		long m = -cond;
		return (a & m) | (b & ~m);
	}

	/// <summary><c>ct_max</c>.</summary>
	internal static int Max32(int a, int b) {
		return Select32(LtI32(b, a), a, b);
	}

	/// <summary><c>ct_min</c>.</summary>
	internal static int Min32(int a, int b) {
		return Select32(LtI32(a, b), a, b);
	}

	/// <summary><c>ct_max0</c>: max(e, 0).</summary>
	internal static int Max0(int e) {
		return e & ~(e >> 31);
	}

	/// <summary><c>ct_abs64</c>.</summary>
	internal static long Abs64(long x) {
		long m = x >> 63;
		return (x ^ m) - m;
	}

	/// <summary><c>ct_shr_sat64</c>: x &gt;&gt;&gt; s, 0 for s &gt;= 64 (s read as unsigned).</summary>
	internal static long ShrSat64(long x, int s) {
		long inRange = -LtU64(s & M32, 64);
		return (x >>> (s & 63)) & inRange;
	}

	/// <summary>The number of leading zero bits of x, 64 for 0, by a fixed sequence of masked steps.</summary>
	internal static int Clz64(long x) {
		int n = 0;
		for (int s = 32; s > 0; s >>= 1) {
			int z = (int)(NonZero64(x >>> (64 - s)) ^ 1);
			int step = s & -z;
			n += step;
			x <<= step;
		}
		return n + (int)((x >>> 63) ^ 1);
	}

	/// <summary><c>__builtin_clrsbll</c>: the number of bits after the sign bit equal to it.</summary>
	internal static int Clrsb64(long x) {
		return Clz64(x ^ (x >> 63)) - 1;
	}

	/// <summary>The high 64 bits of the unsigned 128-bit product a * b.</summary>
	internal static long MulHighU(long a, long b) {
		long al = a & M32;
		long ah = a >>> 32;
		long bl = b & M32;
		long bh = b >>> 32;
		long p00 = al * bl;
		long p01 = al * bh;
		long p10 = ah * bl;
		long p11 = ah * bh;
		long mid = (p00 >>> 32) + (p01 & M32) + (p10 & M32);
		return p11 + (p01 >>> 32) + (p10 >>> 32) + (mid >>> 32);
	}

	/// <summary><c>ct_mul_high</c>: the high 64 bits of the signed 128-bit product a * b.</summary>
	internal static long MulHigh(long a, long b) {
		long hi = MulHighU(a, b);
		hi -= (a >> 63) & b;
		hi -= (b >> 63) & a;
		return hi;
	}

	/// <summary><c>ct_sqr_high</c>: the high 64 bits of a^2.</summary>
	internal static long SqrHigh(long a) {
		return MulHigh(a, a);
	}

	/// <summary>
	/// <c>ct_isqrt_32</c>: floor(sqrt(n)) for an unsigned 32-bit n, by a fixed masked binary search.
	/// </summary>
	internal static long Isqrt32(int n) {
		long nn = n & M32;
		long res = 0;
		for (int bit = 15; bit >= 0; bit--) {
			long temp = res | (1L << bit);
			long le = ((nn - temp * temp) >>> 63) ^ 1;
			// temp^2 <= n, both below 2^32
			long m = -le;
			res = (m & temp) | (~m & res);
		}
		return res;
	}

	/// <summary><c>ct_div_unsigned_nonzero</c>: floor(x / y) for y != 0, by restoring division.</summary>
	internal static long DivUnsignedNonzero(long x, long y) {
		long q = 0;
		long r = 0;
		for (int i = 63; i >= 0; i--) {
			r = (r << 1) | ((x >>> i) & 1);
			long diff = r - y;
			long borrow = ((~r & y) | ((~r | y) & diff)) >>> 63;
			long m = -(1 - borrow);
			r = (diff & m) | (r & ~m);
			q = (q << 1) | (1 & m);
		}
		return q;
	}

	/// <summary><c>ct_div128_by64</c>: floor((xhi:xlo) / y) for xhi &lt; y, y != 0.</summary>
	private static long Div128By64(long xhi, long xlo, long y) {
		long rlo = xhi;
		long q = 0;
		for (int i = 63; i >= 0; i--) {
			long rhi = rlo >>> 63;
			rlo = (rlo << 1) | ((xlo >>> i) & 1);
			long ge = rhi | (1 - LtU64(rlo, y));
			rlo = rlo - (y & -ge);
			q = (q << 1) | ge;
		}
		return q;
	}

	// ---- limb arithmetic --------------------------------------------------------------------------------------------
	/// <summary>z = x + y + c over 64 bits for c in {0, 1}; returns the carry out.</summary>
	private static long AddCarry(long x, long y, long c, long[] z, int zOff) {
		long s = x + y;
		long c1 = ((x & y) | ((x | y) & ~s)) >>> 63;
		long s2 = s + c;
		long c2 = (s & ~s2) >>> 63;
		z[zOff] = s2;
		return c1 | c2;
	}

	/// <summary>z = x - y - b over 64 bits for b in {0, 1}; returns the borrow out.</summary>
	private static long SubBorrow(long x, long y, long b, long[] z, int zOff) {
		long d = x - y;
		long b1 = ((~x & y) | ((~x | y) & d)) >>> 63;
		long d2 = d - b;
		long b2 = (~d & d2) >>> 63;
		z[zOff] = d2;
		return b1 | b2;
	}

	// ---- ibz_t ------------------------------------------------------------------------------------------------------
	/// <summary>
	/// <c>ibz_set</c>: a = x truncated to bitlen bits as a signed integer, bitlen in [0, 32], 0 meaning 1.
	/// </summary>
	internal void Set(IbzCt a, int x, int bitlen) {
		bitlen += (bitlen == 0) ? 1 : 0;
		a.bitlen = bitlen <= 32 ? bitlen : 32;
		long v = x;
		long keep = -1L >>> (64 - a.bitlen);
		v &= keep;
		long top = 1L << (a.bitlen - 1);
		a.limbs[0] = (v & (top - 1)) - (v & top);
	}

	/// <summary><c>ibz_copy</c>.</summary>
	internal static void Copy(IbzCt target, IbzCt source) {
		JavaSystem.Arraycopy(source.limbs, 0, target.limbs, 0, NumLimbs(source.bitlen));
		target.bitlen = source.bitlen;
	}

	/// <summary><c>ibz_cswap</c>: swaps a and b, bounds included, when mask is all ones.</summary>
	internal void Cswap(IbzCt a, IbzCt b, long mask) {
		for (int i = 0; i < nlimbs; i++) {
			long t = mask & (a.limbs[i] ^ b.limbs[i]);
			a.limbs[i] ^= t;
			b.limbs[i] ^= t;
		}
		int t1 = (int)mask & (a.bitlen ^ b.bitlen);
		a.bitlen ^= t1;
		b.bitlen ^= t1;
	}

	/// <summary><c>ibz_is_positive</c>: all ones if a &gt;= 0, else 0.</summary>
	internal static long IsPositive(IbzCt a) {
		return (a.limbs[NumLimbs(a.bitlen) - 1] >>> 63) - 1;
	}

	/// <summary>
	/// <c>ibz_set_bound_ct</c>: a larger bound sign-extends the value, a smaller one truncates it to that many bits as
	/// a signed integer; 0 means 1. The bound is public, the value not.
	/// </summary>
	internal void SetBoundCt(IbzCt a, int bitlen) {
		bitlen = bitlen < 0 ? 0 : bitlen;
		bitlen = bitlen > maxBits ? maxBits : bitlen;
		if (bitlen >= a.bitlen) {
			int n0 = NumLimbs(a.bitlen);
			int n1 = NumLimbs(bitlen);
			long bit = (n0 > 0) ? (a.limbs[n0 - 1] >>> 63) : 0;
			for (int i = n0; i < n1; i++) {
				a.limbs[i] = -bit;
			}
			a.bitlen = bitlen;
		}
		else {
			a.bitlen = bitlen + (bitlen == 0 ? 1 : 0);
			int n = NumLimbs(a.bitlen);
			int b = a.bitlen - 64 * (n - 1);
			long maskP = (b >= 64) ? -1L : ((1L << b) - 1);
			long signmask = -((a.limbs[n - 1] >>> (b - 1)) & 1);
			a.limbs[n - 1] = (a.limbs[n - 1] & maskP) | (signmask & ~maskP);
		}
	}

	/// <summary><c>ibz_add</c>: the sum over the limbs of the bound max + 1, capped at <c>IBZ_MAX_BITS</c>.</summary>
	internal void Add(IbzCt sum, IbzCt a, IbzCt b) {
		int la = NumLimbs(a.bitlen);
		int lb = NumLimbs(b.bitlen);
		long aHi = ~IsPositive(a);
		long bHi = ~IsPositive(b);
		int n = JavaMath.Min(JavaMath.Max(a.bitlen, b.bitlen) + 1, maxBits);
		sum.bitlen = n;
		long carry = 0;
		for (int i = 0; i < NumLimbs(n); i++) {
			long x = i < la ? a.limbs[i] : aHi;
			long y = i < lb ? b.limbs[i] : bHi;
			carry = AddCarry(x, y, carry, sum.limbs, i);
		}
	}

	/// <summary><c>ibz_sub</c>.</summary>
	internal void Sub(IbzCt diff, IbzCt a, IbzCt b) {
		int la = NumLimbs(a.bitlen);
		int lb = NumLimbs(b.bitlen);
		long aHi = ~IsPositive(a);
		long bHi = ~IsPositive(b);
		int n = JavaMath.Min(JavaMath.Max(a.bitlen, b.bitlen) + 1, maxBits);
		diff.bitlen = n;
		long borrow = 0;
		for (int i = 0; i < NumLimbs(n); i++) {
			long x = i < la ? a.limbs[i] : aHi;
			long y = i < lb ? b.limbs[i] : bHi;
			borrow = SubBorrow(x, y, borrow, diff.limbs, i);
		}
	}

	/// <summary><c>ibz_neg</c>.</summary>
	internal static void Neg(IbzCt neg, IbzCt a) {
		Cneg(neg, a, -1L);
	}

	/// <summary>
	/// <c>ibz_cneg</c>: out = -a when mask is all ones, a when it is 0, over the limbs of a's bound.
	/// </summary>
	internal static void Cneg(IbzCt @out, IbzCt a, long mask) {
		int n = NumLimbs(a.bitlen);
		long carry = mask & 1;
		for (int i = 0; i < n; i++) {
			long x = a.limbs[i] ^ mask;
			long t = x + carry;
			carry = (x & ~t) >>> 63 & carry;
			@out.limbs[i] = t;
		}
		@out.bitlen = a.bitlen;
	}

	/// <summary><c>ibz_abs</c>.</summary>
	internal static void Abs(IbzCt abs, IbzCt a) {
		Cneg(abs, a, ~IsPositive(a));
	}

	/// <summary>
	/// <c>ibz_mul</c>: the product over the limbs of the bound a + b - 1, capped at <c>IBZ_MAX_BITS</c>.
	/// </summary>
	internal void Mul(IbzCt prod, IbzCt a, IbzCt b) {
		long m1Neg = ~IsPositive(a);
		long m2Neg = ~IsPositive(b);
		IbzCt m1 = NewIbz();
		IbzCt m2 = NewIbz();
		Cneg(m1, a, m1Neg);
		Cneg(m2, b, m2Neg);
		IbzCt res = NewIbz();
		res.bitlen = JavaMath.Min(a.bitlen + b.bitlen - 1, maxBits);
		int n1 = NumLimbs(m1.bitlen);
		int n2 = NumLimbs(m2.bitlen);
		for (int i = 0; i < n1; i++) {
			long carry = 0;
			int n3 = JavaMath.Min(n2, nlimbs - i);
			for (int j = 0; j < n3; j++) {
				carry = MulAcc(m1.limbs[i], m2.limbs[j], res.limbs, i + j, carry);
			}
			if (i + n2 < nlimbs) {
				res.limbs[i + n2] = carry;
			}
		}
		Cneg(prod, res, m1Neg ^ m2Neg);
	}

	/// <summary>z[off] = low(x * y + z[off] + carry); returns the high word.</summary>
	private static long MulAcc(long x, long y, long[] z, int off, long carry) {
		long lo = x * y;
		long hi = MulHighU(x, y);
		long acc = z[off];
		long s = lo + acc;
		hi += ((lo & acc) | ((lo | acc) & ~s)) >>> 63;
		long s2 = s + carry;
		hi += ((s & carry) | ((s | carry) & ~s2)) >>> 63;
		z[off] = s2;
		return hi;
	}

	/// <summary><c>ibz_bitsize_ct</c>: the bit length of |a|, found without branching on the limbs.</summary>
	internal static int BitsizeCt(IbzCt a) {
		int nwords = NumLimbs(a.bitlen);
		IbzCt absA = new IbzCt(a.limbs.Length);
		Cneg(absA, a, ~IsPositive(a));
		long topWord = 0;
		long topIdx = 0;
		long found = 0;
		for (int i = nwords - 1; i >= 0; i--) {
			long w = absA.limbs[i];
			long nz = NonZero64(w);
			long take = -(nz & (1 - found));
			topWord = (topWord & ~take) | (w & take);
			topIdx = (topIdx & ~take) | ((long)i & take);
			found |= nz;
		}
		return (int)topIdx * 64 + (64 - Clz64(topWord));
	}

	/// <summary><c>ibz_mul_2exp</c>: a * 2^exp for a public exp, the bound growing by exp.</summary>
	internal void Mul2exp(IbzCt product, IbzCt a, int exp) {
		Copy(product, a);
		if (exp == 0) {
			return;
		}
		int bitlenOut = JavaMath.Min(a.bitlen + exp, maxBits);
		SetBoundCt(product, bitlenOut);
		ShiftLeftPublic(product.limbs, exp, NumLimbs(bitlenOut));
	}

	/// <summary>x = x &lt;&lt; shift over nwords limbs, for a public shift (multiple_mp_shiftl).</summary>
	private static void ShiftLeftPublic(long[] x, int shift, int nwords) {
		int ws = shift >>> 6;
		int bs = shift & 63;
		for (int i = nwords - 1; i >= 0; i--) {
			int src = i - ws;
			long lo = src >= 0 ? x[src] : 0;
			long hi = src - 1 >= 0 ? x[src - 1] : 0;
			x[i] = bs == 0 ? lo : (lo << bs) | (hi >>> (64 - bs));
		}
	}

	/// <summary><c>ibz_mul_by_int_and_set_bound</c>: a * b truncated to result_bound bits.</summary>
	internal void MulByIntAndSetBound(IbzCt prod, IbzCt a, int b, int resultBound) {
		long xs = -(long)(b >>> 31);
		long xmag = ((long)b ^ xs) - xs;
		int la = NumLimbs(a.bitlen);
		long @as = -(a.limbs[la - 1] >>> 63);
		Cneg(prod, a, @as);
		int n = NumLimbs(resultBound);
		long carry = 0;
		for (int i = 0; i < n; i++) {
			long ai = i < la ? prod.limbs[i] : 0;
			long lo = ai * xmag;
			long hi = MulHighU(ai, xmag);
			long s = lo + carry;
			hi += ((lo & carry) | ((lo | carry) & ~s)) >>> 63;
			prod.limbs[i] = s;
			carry = hi;
		}
		prod.bitlen = n * 64;
		Cneg(prod, prod, @as ^ xs);
		SetBoundCt(prod, resultBound);
	}

	/// <summary><c>ibz_add_and_set_bound</c>.</summary>
	internal void AddAndSetBound(IbzCt sum, IbzCt a, IbzCt b, int resultBound) {
		Add(sum, a, b);
		SetBoundCt(sum, resultBound);
	}

	/// <summary>
	/// <c>ibz_extract_u64</c>: bits [offset, offset + 64) of |a|, read without branching on offset; offset may be
	/// negative, the bits below 0 reading as 0.
	/// </summary>
	internal static long ExtractU64(IbzCt a, int offset) {
		IbzCt absA = new IbzCt(a.limbs.Length);
		Cneg(absA, a, ~IsPositive(a));
		int n = NumLimbs(absA.bitlen);
		int wordOff = offset >> 6;
		int bitOff = offset & 63;
		long w0 = 0;
		long w1 = 0;
		for (int idx = 0; idx < n; idx++) {
			long hit0 = -(NonZero64(idx ^ wordOff) ^ 1);
			long hit1 = -(NonZero64(idx ^ (wordOff + 1)) ^ 1);
			w0 |= absA.limbs[idx] & hit0;
			w1 |= absA.limbs[idx] & hit1;
		}
		return (w0 >>> bitOff) | ((w1 << 1) << (63 - bitOff));
	}

	/// <summary><c>ibz_extract_i64</c>: the low 63 bits of <c>extractU64</c>, with the sign of a.</summary>
	internal static long ExtractI64(IbzCt a, int offset) {
		long u = ExtractU64(a, offset) & 0x7FFFFFFFFFFFFFFFL;
		long s = 1 - 2 * (IsPositive(a) + 1);
		return s * u;
	}

	/// <summary><c>ibz_get</c>: the low 32 bits of the value, as a signed integer.</summary>
	internal static int Get(IbzCt a) {
		return (int)a.limbs[0];
	}

	// ---- secret shifts (mp_shl_ct, mp_shift_ct) ---------------------------------------------------------------------
	/// <summary><c>mp_shift_word_stages</c>: how many word stages cover any |shift| &lt;= max_shift. Public.</summary>
	private static int WordStages(int maxShift) {
		int maxWs = maxShift >> 6;
		int nw = 0;
		while ((maxWs >> nw) != 0) {
			nw++;
		}
		return nw;
	}

	/// <summary>
	/// <c>mp_shl_ct</c>: t &lt;&lt;= shift over nwords limbs, for a secret shift &gt;= 0 and a public max_shift.
	/// </summary>
	private static void ShlCt(long[] t, int nwords, int shift, int maxShift) {
		int nw = WordStages(maxShift);
		int ws = shift >> 6;
		int bs = shift & 63;
		for (int b = 0; b < nw; b++) {
			int off = 1 << b;
			long m = -(long)((ws >> b) & 1);
			for (int i = nwords - 1; i >= 0; i--) {
				int src = i - off;
				long cand = src >= 0 ? t[src] : 0;
				t[i] ^= (t[i] ^ cand) & m;
			}
		}
		for (int i = nwords - 1; i >= 0; i--) {
			long lo = t[i];
			long hi = i - 1 >= 0 ? t[i - 1] : 0;
			t[i] = (lo << bs) | ((hi >>> 1) >>> (63 - bs));
		}
	}

	/// <summary>
	/// <c>mp_shift_ct</c>: t = t &lt;&lt; shift for shift &gt;= 0, the arithmetic right shift of t by -shift otherwise,
	/// over nwords limbs; shift, its sign included, is secret, max_shift public.
	/// </summary>
	private static void ShiftCt(long[] t, int nwords, int shift, int maxShift) {
		int nw = WordStages(maxShift);
		int sgn = shift >> 31;
		int mag = (shift ^ sgn) - sgn;
		long dir = sgn;
		int ws = mag >> 6;
		int bs = mag & 63;
		long[] cur = t;
		long[] nxt = new long[nwords];
		long sign = -(t[nwords - 1] >>> 63);
		for (int b = 0; b < nw; b++) {
			int off = 1 << b;
			long m = -(long)((ws >> b) & 1);
			for (int i = 0; i < nwords; i++) {
				int sl = i - off;
				int sr = i + off;
				long cl = sl >= 0 ? cur[sl] : 0;
				long cr = sr < nwords ? cur[sr] : sign;
				long cand = cl ^ ((cl ^ cr) & dir);
				nxt[i] = cur[i] ^ ((cur[i] ^ cand) & m);
			}
			long[] tmp = cur;
			cur = nxt;
			nxt = tmp;
		}
		for (int i = 0; i < nwords; i++) {
			long lo = cur[i];
			long hl = i - 1 >= 0 ? cur[i - 1] : 0;
			long hr = i + 1 < nwords ? cur[i + 1] : sign;
			long vl = (lo << bs) | ((hl >>> 1) >>> (63 - bs));
			long vr = (lo >>> bs) | ((hr << 1) << (63 - bs));
			nxt[i] = vl ^ ((vl ^ vr) & dir);
		}
		if (nxt != t) {
			JavaSystem.Arraycopy(nxt, 0, t, 0, nwords);
		}
	}

	/// <summary>
	/// <c>ibz_ct_shift</c>: a * 2^shift, or floor(a / 2^-shift) for shift &lt; 0, truncated to out_bitlen bits.
	/// </summary>
	internal void CtShift(IbzCt res, IbzCt a, int shift, int maxShift, int outBitlen) {
		int workBitlen = a.bitlen > outBitlen ? a.bitlen : outBitlen;
		int nwords = NumLimbs(workBitlen);
		IbzCt t = NewIbz();
		Copy(t, a);
		SetBoundCt(t, workBitlen);
		ShiftCt(t.limbs, nwords, shift, maxShift);
		t.bitlen = NumLimbs(outBitlen) * 64;
		SetBoundCt(t, outBitlen);
		Copy(res, t);
	}

	/// <summary><c>ibz_ct_shl</c>: a * 2^shift for a secret shift &gt;= 0, truncated to out_bitlen bits.</summary>
	internal void CtShl(IbzCt res, IbzCt a, int shift, int maxShift, int outBitlen) {
		int workBitlen = a.bitlen > outBitlen ? a.bitlen : outBitlen;
		int nwords = NumLimbs(workBitlen);
		Copy(res, a);
		SetBoundCt(res, workBitlen);
		ShlCt(res.limbs, nwords, shift, maxShift);
		res.bitlen = NumLimbs(outBitlen) * 64;
		SetBoundCt(res, outBitlen);
	}

	// ---- wide products ----------------------------------------------------------------------------------------------
	/// <summary>
	/// <c>mp_wide_signed_mul</c>: out = a * b, with sign +1 when a or b is zero, over na + nb + 1 words, returned.
	/// Wider than <c>IBZ_MAX_BITS</c> allows, as in C.
	/// </summary>
	private static int WideSignedMul(long[] @out, IbzCt a, IbzCt b) {
		long signA = ~IsPositive(a);
		long signB = ~IsPositive(b);
		long signProd = (signA ^ signB) & CtNonzeroMask(a) & CtNonzeroMask(b);
		IbzCt absA = new IbzCt(a.limbs.Length);
		IbzCt absB = new IbzCt(b.limbs.Length);
		Cneg(absA, a, signA);
		Cneg(absB, b, signB);
		int na = NumLimbs(a.bitlen);
		int nb = NumLimbs(b.bitlen);
		int nwords = na + nb + 1;
		long[] prod = new long[nwords];
		for (int i = 0; i < na; i++) {
			long carry = 0;
			for (int j = 0; j < nb; j++) {
				carry = MulAcc(absA.limbs[i], absB.limbs[j], prod, i + j, carry);
			}
			prod[i + nb] = carry;
		}
		SignedFinishMasked(@out, prod, nwords, signProd);
		return nwords;
	}

	/// <summary>
	/// <c>mp_signed_finish</c>: out = -mag when sign is all ones, mag when it is 0, over nwords words.
	/// </summary>
	private static void SignedFinishMasked(long[] @out, long[] mag, int nwords, long sign) {
		long carry = 1;
		for (int i = 0; i < nwords; i++) {
			long x = ~mag[i];
			long t = x + carry;
			carry = (x & ~t) >>> 63 & carry;
			@out[i] = mag[i] ^ ((mag[i] ^ t) & sign);
		}
	}

	/// <summary><c>mp_ashr_bits</c>: out = x &gt;&gt; k, arithmetic, over nwords words, for a public k.</summary>
	private static void AshrBits(long[] @out, long[] x, int nwords, int k) {
		long sign = -(x[nwords - 1] >>> 63);
		int wordShift = k >>> 6;
		int bitShift = k & 63;
		for (int i = 0; i < nwords; i++) {
			int src = i + wordShift;
			long lo = src < nwords ? x[src] : sign;
			long hi = src + 1 < nwords ? x[src + 1] : sign;
			@out[i] = bitShift == 0 ? lo : (lo >>> bitShift) | (hi << (64 - bitShift));
		}
	}

	/// <summary><c>mp_wide_to_ibz_bound</c>: res = the low words of buf, bounded to out_bitlen.</summary>
	private void WideToIbzBound(IbzCt res, long[] buf, int outBitlen) {
		int nout = NumLimbs(outBitlen);
		IbzCt @out = NewIbz();
		JavaSystem.Arraycopy(buf, 0, @out.limbs, 0, nout);
		@out.bitlen = nout * 64;
		SetBoundCt(@out, outBitlen);
		Copy(res, @out);
	}

	/// <summary><c>ibz_ct_highmul_p</c>: floor(a * b / 2^P) truncated to out_bitlen, for a public P.</summary>
	internal void CtHighmulP(IbzCt res, IbzCt a, IbzCt b, int P, int outBitlen) {
		long[] signed = new long[2 * nlimbs + 1];
		int nwords = WideSignedMul(signed, a, b);
		long[] shifted = new long[2 * nlimbs + 1];
		AshrBits(shifted, signed, nwords, P);
		WideToIbzBound(res, shifted, outBitlen);
	}

	/// <summary>
	/// <c>ibz_ct_highmul_s</c>: a * b shifted by a secret shift as in <c>ctShift</c>, truncated to out_bitlen.
	/// </summary>
	internal void CtHighmulS(IbzCt res, IbzCt a, IbzCt b, int shift, int maxShift, int outBitlen) {
		long[] t = new long[2 * nlimbs + 1];
		int nwords = WideSignedMul(t, a, b);
		ShiftCt(t, nwords, shift, maxShift);
		WideToIbzBound(res, t, outBitlen);
	}

	// ---- masks ------------------------------------------------------------------------------------------------------
	/// <summary><c>ibz_ct_lt_mask</c>: all ones if a &lt; b, else 0.</summary>
	internal static long CtLtMask(IbzCt a, IbzCt b) {
		int la = NumLimbs(a.bitlen);
		int lb = NumLimbs(b.bitlen);
		int n = la > lb ? la : lb;
		long sa = -(a.limbs[la - 1] >>> 63);
		long sb = -(b.limbs[lb - 1] >>> 63);
		long[] top = new long[1];
		long borrow = 0;
		for (int i = 0; i <= n; i++) {
			long x = i < la ? a.limbs[i] : sa;
			long y = i < lb ? b.limbs[i] : sb;
			borrow = SubBorrow(x, y, borrow, top, 0);
		}
		return -(top[0] >>> 63);
	}

	/// <summary><c>ibz_ct_nonzero_mask</c>: all ones if a != 0, else 0.</summary>
	internal static long CtNonzeroMask(IbzCt a) {
		long acc = 0;
		for (int i = 0; i < NumLimbs(a.bitlen); i++) {
			acc |= a.limbs[i];
		}
		return -NonZero64(acc);
	}

	// ---- fixed point ------------------------------------------------------------------------------------------------
	/// <summary>
	/// <c>ibz_ct_fp_recip</c>: W ~ 2^(P + s) / D for s = bitsize(D), returned, by nrounds Newton steps from a 64-bit
	/// seed, at scale 2^P and width P + 4. D &gt; 0 and P &gt; 63.
	/// </summary>
	internal int CtFpRecip(IbzCt W, IbzCt D, int P, int nrounds) {
		int s = BitsizeCt(D);
		int shift = P - s;
		int maxShift = P > D.bitlen ? P : D.bitlen;
		int wbits = P + 4;
		IbzCt Dn = NewIbz();
		CtShift(Dn, D, shift, maxShift, wbits);
		long top64 = ExtractU64(Dn, P - 64);
		long q64 = Div128By64(0x7FFFFFFFFFFFFFFFL, unchecked((long)0xFFFFFFFFFFFFFFFFUL), top64);
		// w = q64 << (P - 63), copied in as ibz_copy_digits does (bound 65) and shifted by the masked shift
		IbzCt w = NewIbz();
		w.limbs[0] = q64;
		w.limbs[1] = 0;
		w.bitlen = 65;
		CtShl(w, w, P - 63, P - 63, wbits);
		IbzCt twoScaled = NewIbz();
		Set(twoScaled, 1, 2);
		Mul2exp(twoScaled, twoScaled, P + 1);
		SetBoundCt(twoScaled, wbits + 2);
		for (int i = 0; i < nrounds; i++) {
			IbzCt t = NewIbz();
			IbzCt u = NewIbz();
			CtHighmulP(t, Dn, w, P, wbits);
			SetBoundCt(t, wbits + 2);
			Sub(u, twoScaled, t);
			CtHighmulP(w, w, u, P, wbits);
		}
		Copy(W, w);
		SetBoundCt(W, wbits);
		return s;
	}

	/// <summary>
	/// <c>ibz_ct_round_shift_limb</c>: round(x / 2^P), ties up, for P and out_bitlen multiples of 64.
	/// </summary>
	internal void CtRoundShiftLimb(IbzCt q, IbzCt x, int P, int outBitlen) {
		int pLimb = P / 64;
		int nq = outBitlen / 64;
		IbzCt xw = NewIbz();
		Copy(xw, x);
		SetBoundCt(xw, (pLimb + nq) * 64);
		long roundBit = 0;
		if (pLimb > 0) {
			roundBit = (xw.limbs[pLimb - 1] >>> 63) & 1;
		}
		IbzCt res = NewIbz();
		long carry = roundBit;
		for (int i = 0; i < nq; i++) {
			carry = AddCarry(xw.limbs[pLimb + i], 0, carry, res.limbs, i);
		}
		res.bitlen = outBitlen;
		Copy(q, res);
	}
}
