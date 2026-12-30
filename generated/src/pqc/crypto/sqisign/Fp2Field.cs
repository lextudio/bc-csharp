namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Mod = Org.BouncyCastle.Math.Raw.Mod;

/*
 * Arithmetic in GF(p) and in GF(p^2) = GF(p)[i]/(i^2 + 1) for the SQIsign v3 primes p = c * 2^f - 1 (so p = 3 mod 4),
 * p324_3, p500_27 and p664_17. Port of {@code src/gf/ref/lvlx/fp2.c} and of the {@code fp_*} API over the per-prime
 * modular arithmetic in {@code src/gf/ref/<set>/fp_<set>_64.inc}; one instance serves each parameter set.
 * <p>
 * Elements live in {@link Fp} / {@link Fp2} cells in Montgomery form, as in C: a cell holds a representative v of
 * x R mod p with 0 &lt;= v &lt; 2p, in nl limbs of radix 2^r (r = 28, 29, 28 and nl = 12, 18, 24, so R = 2^336, 2^522
 * and 2^672), the low nl - 1 limbs in [0, 2^r) and the top limb holding v &gt;&gt; r (nl - 1); the limbs above nl stay
 * zero. Multiplication, addition and subtraction are the generated kernels {@link FpP324}, {@link FpP500} and
 * {@link FpP664}, which take and return this form, and every other operation is built on them. C uses another R and
 * other limbs, which no output can see.
 * </p>
 * <p>
 * The canonical value in [0, p), the element itself, is computed only where an output depends on it: in
 * {@link #fpEncode}, in the order {@link #fp2LessThan}, in the tests for zero, one and equality (zero has the
 * representatives 0 and p, one has R mod p and R mod p + p) and in the inversion. So every output agrees with C's.
 * Where an operation's result is not fixed by the mathematics alone - which square root {@link #fp2Sqrt(Fp2)}
 * returns, and what the square roots return for a non-square - the C formula is followed step for step.
 * </p>
 * <p>
 * As in C, every operation except {@link #fp2PowVartime} runs in time independent of the values of its operands: the
 * kernels and the limb loops have bounds fixed by p, products are reduced without division, canonicalisation,
 * comparisons and selections are computed with masks, and inversion uses the constant-time safegcd of
 * {@link Mod#modOddInverse}. The one other branch, on which kernel class serves p, depends on p alone. The
 * exponentiations behind the square roots and the quadratic residue test follow a fixed chain that depends only on p.
 * </p>
 * <p>
 * Names and argument order follow the C functions: {@code fp2_mul(x, y, z)} is {@link #fp2Mul(Fp2, Fp2, Fp2)}, the
 * output first; outputs may alias inputs except where a method says otherwise. Predicates return masks, 0xFFFFFFFF
 * for true and 0 for false, and {@code ctl} arguments take the values the C functions take.
 * </p>
 * <p>
 * {@link #fp2Inv}, {@link #fp2Sqrt}, {@link #fp2SqrtVerify}, {@link #fp2BatchedInv} and {@link #fp2PowVartime} zero
 * the cells they allocate before they return, since {@link EcPairing} calls them on values derived from the secret
 * torsion basis. The other operations, the multiplication and squaring among them, do not zero their working cells.
 * </p>
 */
internal sealed partial class Fp2Field {
	private const long M = 0xFFFFFFFFL;

	/* The prime p. */
	internal readonly BigInteger p;

	/* {@code FP_ENCODED_BYTES}: bytes of the little-endian encoding of an element of GF(p). */
	internal readonly int encodedBytes;

	/* {@code FP2_ENCODED_BYTES}. */
	internal readonly int fp2EncodedBytes;

	/* p = c * 2^f - 1. */
	private readonly int c;

	private readonly int f;

	/* Which kernel class serves p: 0 for {@link FpP324}, 1 for {@link FpP500}, 2 for {@link FpP664}. */
	private readonly int kSel;

	/* The representation's radix 2^r and number of limbs nl, and 2^r - 1. */
	private readonly int r;

	private readonly int nl;

	private readonly int rMask;

	/* p in the radix limbs. */
	private readonly int[] pR;

	/* The integer 0, which {@link #fpNeg} subtracts from. */
	private readonly int[] zero;

	/* The integer 1: multiplying by it takes an element out of Montgomery form, to a value in [0, p]. */
	private readonly int[] intOne;

	/* R mod p, one in Montgomery form. */
	private readonly int[] montOne;

	/* R^2 mod p: multiplying an integer below 2p by it puts the integer into Montgomery form. */
	private readonly int[] montR2;

	/* R^3 mod p: multiplying (x R)^-1 by it gives x^-1 in Montgomery form. */
	private readonly int[] montR3;

	/* p in 32-bit limbs, for {@link Mod#modOddInverse}, and their number. */
	private readonly int[] p32;

	private readonly int n32;

	/* R^-1 mod p, for {@link #fpToBigInteger}. */
	private readonly BigInteger rInv;

	internal Fp2Field(BigInteger p) {
		BigInteger pPlus1 = p.Add(BigIntegers.One);
		int f = pPlus1.GetLowestSetBit();
		BigInteger c = pPlus1.ShiftRight(f);
		// the primes the kernels are generated for
		if (f == 324 && c.Equals(BigInteger.ValueOf(3))) {
			this.kSel = 0;
		}
		else if (f == 500 && c.Equals(BigInteger.ValueOf(27))) {
			this.kSel = 1;
		}
		else if (f == 664 && c.Equals(BigInteger.ValueOf(17))) {
			this.kSel = 2;
		}
		else {
			throw new System.ArgumentException("unsupported prime");
		}
		this.p = p;
		this.encodedBytes = (p.BitLength() + 7) / 8;
		this.fp2EncodedBytes = 2 * encodedBytes;
		this.c = c.IntValue();
		this.f = f;
		this.r = kSel == 1 ? 29 : 28;
		this.nl = kSel == 0 ? 12 : (kSel == 1 ? 18 : 24);
		this.rMask = (1 << r) - 1;
		BigInteger R = BigIntegers.One.ShiftLeft(r * nl);
		this.pR = Radix(p);
		this.zero = new int[nl];
		this.intOne = Radix(BigIntegers.One);
		this.montOne = Radix(R.Mod(p));
		this.montR2 = Radix(R.Multiply(R).Mod(p));
		this.montR3 = Radix(R.Multiply(R).Multiply(R).Mod(p));
		this.n32 = (p.BitLength() + 31) >>> 5;
		this.p32 = new int[n32];
		for (int i = 0; i < n32; i++) {
			p32[i] = p.ShiftRight(32 * i).IntValue();
		}
		this.rInv = R.ModInverse(p);
	}

	/* v, which must lie in [0, 2^(r nl)), in the radix limbs; not constant time, for constants. */
	private int[] Radix(BigInteger v) {
		int[] @out = new int[nl];
		for (int i = 0; i < nl - 1; i++) {
			@out[i] = v.IntValue() & rMask;
			v = v.ShiftRight(r);
		}
		@out[nl - 1] = v.IntValue();
		return @out;
	}

	// ---- limb arithmetic ---------------------------------------------------------------------------------------
	/* 0xFFFFFFFF when z == 0, else 0. */
	private static int IsZeroMask(int z) {
		return ((z | -z) >> 31) ^ -1;
	}

	/* z = x y / R mod p. */
	private void Mul(int[] z, int[] x, int[] y) {
		if (kSel == 0) {
			FpP324.Mul(x, y, z);
		}
		else if (kSel == 1) {
			FpP500.Mul(x, y, z);
		}
		else {
			FpP664.Mul(x, y, z);
		}
	}

	private void Sqr(int[] z, int[] x) {
		Mul(z, x, x);
	}

	/* z = x + y mod p. */
	private void Add(int[] z, int[] x, int[] y) {
		if (kSel == 0) {
			FpP324.Add(x, y, z);
		}
		else if (kSel == 1) {
			FpP500.Add(x, y, z);
		}
		else {
			FpP664.Add(x, y, z);
		}
	}

	/* z = x - y mod p. */
	private void Sub(int[] z, int[] x, int[] y) {
		if (kSel == 0) {
			FpP324.Sub(x, y, z);
		}
		else if (kSel == 1) {
			FpP500.Sub(x, y, z);
		}
		else {
			FpP664.Sub(x, y, z);
		}
	}

	/* 0xFFFFFFFF when the value of the radix limbs t, normalised, is below p, else 0. */
	private int BelowP(int[] t) {
		long b = 0;
		for (int i = 0; i < nl - 1; i++) {
			b += (long)t[i] - pR[i];
			b >>= r;
		}
		b += (long)t[nl - 1] - pR[nl - 1];
		return (int)(b >> 63);
	}

	/* dst = src mod p for normalised radix limbs src below 2p: src - p when src &gt;= p, else src. */
	private void Canon(int[] dst, int[] src) {
		int s = ~BelowP(src);
		long b = 0;
		for (int i = 0; i < nl - 1; i++) {
			b += (long)src[i] - (pR[i] & s);
			dst[i] = (int)b & rMask;
			b >>= r;
		}
		dst[nl - 1] = (int)(b + src[nl - 1] - (pR[nl - 1] & s));
	}

	/* dst = the canonical value of the element a, in [0, p): out of Montgomery form into [0, p], then mod p. */
	private void Value(int[] dst, int[] a) {
		Mul(dst, a, intOne);
		Canon(dst, dst);
	}

	/*
	 * w[0..n32) = the radix limbs t as 32-bit words, for t &lt; 2^(32 n32). Word k gathers the bits of limbs j to
	 * j + 2, j = 32k / r: as r &gt;= 28, three limbs always cover 32 bits. The indices depend only on p.
	 */
	private void ToWords(int[] t, int[] w) {
		int[] u = new int[nl + 2];
		JavaSystem.Arraycopy(t, 0, u, 0, nl);
		for (int k = 0; k < n32; k++) {
			int bit = 32 * k;
			int j = bit / r;
			int s = bit - j * r;
			long x = ((u[j] & M) >>> s) | ((u[j + 1] & M) << (r - s)) | ((u[j + 2] & M) << (2 * r - s));
			w[k] = (int)x;
		}
	}

	/* t[0..nl) = the 32-bit words w[0..n32), w &lt; 2^(r nl), as normalised radix limbs; w has a zero word n32. */
	private void FromWords(int[] w, int[] t) {
		for (int j = 0; j < nl; j++) {
			int bit = r * j;
			int k = bit >>> 5;
			int s = bit & 31;
			long x = ((w[k] & M) >>> s) | ((w[k + 1] & M) << (32 - s));
			t[j] = (int)x & rMask;
		}
	}

	/* z = x^e for a public exponent e >= 1. */
	private void PowSmall(int[] z, int[] x, int e) {
		int[] t = new int[nl];
		JavaSystem.Arraycopy(x, 0, t, 0, nl);
		for (int bit = 30 - Integers.NumberOfLeadingZeros(e); bit >= 0; bit--) {
			Sqr(t, t);
			if (((e >>> bit) & 1) != 0) {
				Mul(t, t, x);
			}
		}
		JavaSystem.Arraycopy(t, 0, z, 0, nl);
	}

	/*
	 * z = x^((p - 3) / 4), the progenitor from which C derives the inverse, the square root and the quadratic residue
	 * test. As (p - 3) / 4 = c 2^(f - 2) - 1 = c (2^(f - 2) - 1) + (c - 1), it is y^c x^(c - 1) for
	 * y = x^(2^(f - 2) - 1), and y comes from the usual chain for 2^k - 1. The sequence of operations depends only on
	 * p.
	 */
	private void Progenitor(int[] z, int[] x) {
		int k = f - 2;
		int[] y = new int[nl];
		int[] u = new int[nl];
		JavaSystem.Arraycopy(x, 0, y, 0, nl);
		int j = 1;
		for (int bit = 30 - Integers.NumberOfLeadingZeros(k); bit >= 0; bit--) {
			// y = x^(2^j - 1) -> x^(2^(2j) - 1)
			JavaSystem.Arraycopy(y, 0, u, 0, nl);
			for (int i = 0; i < j; i++) {
				Sqr(u, u);
			}
			Mul(y, u, y);
			j <<= 1;
			if (((k >>> bit) & 1) != 0) {
				// -> x^(2^(j + 1) - 1)
				Sqr(y, y);
				Mul(y, y, x);
				j++;
			}
		}
		PowSmall(u, y, c);
		PowSmall(y, x, c - 1);
		Mul(z, u, y);
	}

	/* 0xFFFFFFFF when the element is zero, that is when the representative a is 0 or p. */
	private int IsZero(int[] a) {
		int d0 = 0;
		int dp = 0;
		for (int i = 0; i < nl; i++) {
			d0 |= a[i];
			dp |= a[i] ^ pR[i];
		}
		return IsZeroMask(d0) | IsZeroMask(dp);
	}

	/* 0xFFFFFFFF when the element is one, that is when the representative a is R mod p or R mod p + p. */
	private int IsOne(int[] a) {
		int[] t = new int[nl];
		Canon(t, a);
		int d = 0;
		for (int i = 0; i < nl; i++) {
			d |= t[i] ^ montOne[i];
		}
		return IsZeroMask(d);
	}

	// ---- GF(p): fp.h ---------------------------------------------------------------------------------------------
	internal void FpSetZero(Fp x) {
		int[] v = x.v;
		for (int i = 0; i < nl; i++) {
			v[i] = 0;
		}
	}

	internal void FpSetOne(Fp x) {
		JavaSystem.Arraycopy(montOne, 0, x.v, 0, nl);
	}

	/* val as normalised radix limbs, an integer below 2^32 &lt; 2p; {@code val} is read as unsigned. */
	private int[] Small(int val) {
		int[] t = new int[nl];
		t[0] = val & rMask;
		t[1] = val >>> r;
		return t;
	}

	/* {@code fp_set_small}; {@code val} is read as an unsigned 32-bit integer. */
	internal void FpSetSmall(Fp x, int val) {
		Mul(x.v, Small(val), montR2);
	}

	/* {@code fp_mul_small}; {@code val} is read as an unsigned 32-bit integer. */
	internal void FpMulSmall(Fp x, Fp a, int val) {
		int[] t = Small(val);
		Mul(t, t, montR2);
		Mul(x.v, a.v, t);
	}

	internal int FpIsEqual(Fp a, Fp b) {
		int[] t = new int[nl];
		Sub(t, a.v, b.v);
		return IsZero(t);
	}

	internal int FpIsZero(Fp a) {
		return IsZero(a.v);
	}

	internal void FpCopy(Fp @out, Fp a) {
		JavaSystem.Arraycopy(a.v, 0, @out.v, 0, nl);
	}

	/* {@code fp_encode}: {@link #encodedBytes} bytes of the canonical value, little endian. */
	internal void FpEncode(byte[] dst, int off, Fp a) {
		int[] t = new int[nl];
		Value(t, a.v);
		int[] w = new int[n32];
		ToWords(t, w);
		for (int i = 0; i < encodedBytes; i++) {
			dst[off + i] = (byte)(w[i >>> 2] >>> ((i & 3) << 3));
		}
	}

	/*
	 * {@code fp_decode}: reads {@link #encodedBytes} little-endian bytes. Returns 0xFFFFFFFF when the value is below
	 * p; otherwise sets {@code d} to zero and returns 0. The value is cleared before it is brought into Montgomery
	 * form, so the multiplication only ever sees an integer below p.
	 */
	internal int FpDecode(Fp d, byte[] src, int off) {
		int[] w = new int[n32 + 1];
		for (int i = 0; i < encodedBytes; i++) {
			w[i >>> 2] |= (src[off + i] & 0xFF) << ((i & 3) << 3);
		}
		int[] t = new int[nl];
		FromWords(w, t);
		int below = BelowP(t);
		for (int i = 0; i < nl; i++) {
			t[i] &= below;
		}
		Mul(d.v, t, montR2);
		return below;
	}

	/* {@code fp_select}: d = a0 if ctl == 0, d = a1 if ctl == 0xFFFFFFFF (the only values C allows). */
	internal void FpSelect(Fp d, Fp a0, Fp a1, int ctl) {
		int[] x = a0.v;
		int[] y = a1.v;
		int[] z = d.v;
		for (int i = 0; i < nl; i++) {
			z[i] = x[i] ^ (ctl & (x[i] ^ y[i]));
		}
	}

	/* {@code fp_cswap}: swaps a and b when the low bit of ctl is set. */
	internal void FpCswap(Fp a, Fp b, int ctl) {
		int mask = -(ctl & 1);
		int[] x = a.v;
		int[] y = b.v;
		for (int i = 0; i < nl; i++) {
			int t = mask & (x[i] ^ y[i]);
			x[i] ^= t;
			y[i] ^= t;
		}
	}

	internal void FpAdd(Fp @out, Fp a, Fp b) {
		Add(@out.v, a.v, b.v);
	}

	internal void FpSub(Fp @out, Fp a, Fp b) {
		Sub(@out.v, a.v, b.v);
	}

	internal void FpNeg(Fp @out, Fp a) {
		Sub(@out.v, zero, a.v);
	}

	internal void FpSqr(Fp @out, Fp a) {
		Sqr(@out.v, a.v);
	}

	internal void FpMul(Fp @out, Fp a, Fp b) {
		Mul(@out.v, a.v, b.v);
	}

	/*
	 * {@code fp_inv}: x = 1/x in place, and 0 for 0 (the C code computes x^(p-2)). The inverse of the canonical
	 * x R mod p is x^-1 R^-1, and the multiplication by R^3 mod p brings that to x^-1 R.
	 */
	internal void FpInv(Fp x) {
		int[] t = new int[nl];
		Canon(t, x.v);
		int d = 0;
		for (int i = 0; i < nl; i++) {
			d |= t[i];
		}
		int keep = ~IsZeroMask(d);
		int[] w = new int[n32 + 1];
		int[] z = new int[n32 + 1];
		ToWords(t, w);
		Mod.ModOddInverse(p32, w, z);
		FromWordsMasked(z, t, keep);
		Mul(x.v, t, montR3);
	}

	/*
	 * t[0..nl) = {@link #fromWords}(w) with every limb ANDed with keep. fpInv applies its zero mask here, during the
	 * conversion, rather than in a second pass over the words. Keep the mask inside this loop.
	 */
	private void FromWordsMasked(int[] w, int[] t, int keep) {
		for (int j = 0; j < nl; j++) {
			int bit = r * j;
			int k = bit >>> 5;
			int s = bit & 31;
			long x = ((w[k] & M) >>> s) | ((w[k + 1] & M) << (32 - s));
			t[j] = (int)x & rMask & keep;
		}
	}

	/* {@code fp_is_square}: 0xFFFFFFFF when a is a square in GF(p), zero included (a^((p-1)/2) is 1 or a is 0). */
	internal int FpIsSquare(Fp a) {
		int[] t = new int[nl];
		Progenitor(t, a.v);
		Sqr(t, t);
		Mul(t, t, a.v);
		return IsOne(t) | IsZero(a.v);
	}

	/* {@code fp_sqrt}: a = a^((p+1)/4) in place, a square root when a is a square. */
	internal void FpSqrt(Fp a) {
		int[] t = new int[nl];
		Progenitor(t, a.v);
		Mul(a.v, t, a.v);
	}

	/*
	 * {@code fp_half}: v / 2 for the representative v, plus p first when v is odd. Halving the representative halves
	 * the element, Montgomery form or not, and (v + p) / 2 &lt; 3p / 2 keeps the result below 2p.
	 */
	internal void FpHalf(Fp @out, Fp a) {
		int[] x = a.v;
		int[] z = @out.v;
		int odd = -(x[0] & 1);
		int[] t = new int[nl];
		long carry = 0;
		for (int i = 0; i < nl - 1; i++) {
			carry += (long)x[i] + (pR[i] & odd);
			t[i] = (int)carry & rMask;
			carry >>= r;
		}
		t[nl - 1] = (int)(carry + x[nl - 1] + (pR[nl - 1] & odd));
		for (int i = 0; i < nl - 1; i++) {
			z[i] = (t[i] >>> 1) | ((t[i + 1] & 1) << (r - 1));
		}
		z[nl - 1] = t[nl - 1] >>> 1;
	}

	/* {@code fp_exp3div4}: out = a^((p-3)/4). */
	internal void FpExp3Div4(Fp @out, Fp a) {
		Progenitor(@out.v, a.v);
	}

	/* A new cell holding x mod p; not constant time, for constants and tests. */
	internal Fp FpFromBigInteger(BigInteger x) {
		Fp @out = new Fp();
		JavaSystem.Arraycopy(Radix(x.Mod(p).ShiftLeft(r * nl).Mod(p)), 0, @out.v, 0, nl);
		return @out;
	}

	/* The value of {@code a}, in [0, p); not constant time, for constants and tests. */
	internal BigInteger FpToBigInteger(Fp a) {
		BigInteger v = BigIntegers.Zero;
		for (int i = nl - 1; i >= 0; i--) {
			v = v.ShiftLeft(r).Add(BigInteger.ValueOf(a.v[i] & M));
		}
		return v.Multiply(rInv).Mod(p);
	}

	// ---- GF(p^2): fp2.h ------------------------------------------------------------------------------------------
	/* {@code fp2_set_small}; {@code val} is read as an unsigned 32-bit integer. */
	internal void Fp2SetSmall(Fp2 x, int val) {
		FpSetSmall(x.re, val);
		FpSetZero(x.im);
	}

	/* {@code fp2_mul_small}; {@code m} is read as an unsigned 32-bit integer. */
	internal void Fp2MulSmall(Fp2 x, Fp2 y, int m) {
		FpMulSmall(x.re, y.re, m);
		FpMulSmall(x.im, y.im, m);
	}

	internal void Fp2SetOne(Fp2 x) {
		FpSetOne(x.re);
		FpSetZero(x.im);
	}

	internal void Fp2SetZero(Fp2 x) {
		FpSetZero(x.re);
		FpSetZero(x.im);
	}

	internal int Fp2IsZero(Fp2 a) {
		return FpIsZero(a.re) & FpIsZero(a.im);
	}

	internal int Fp2IsEqual(Fp2 a, Fp2 b) {
		return FpIsEqual(a.re, b.re) & FpIsEqual(a.im, b.im);
	}

	internal int Fp2IsOne(Fp2 a) {
		return IsOne(a.re.v) & FpIsZero(a.im);
	}

	internal void Fp2Copy(Fp2 x, Fp2 y) {
		FpCopy(x.re, y.re);
		FpCopy(x.im, y.im);
	}

	internal void Fp2Add(Fp2 x, Fp2 y, Fp2 z) {
		FpAdd(x.re, y.re, z.re);
		FpAdd(x.im, y.im, z.im);
	}

	internal void Fp2AddOne(Fp2 x, Fp2 y) {
		Fp one = new Fp();
		FpSetOne(one);
		FpAdd(x.re, y.re, one);
		FpCopy(x.im, y.im);
	}

	internal void Fp2Sub(Fp2 x, Fp2 y, Fp2 z) {
		FpSub(x.re, y.re, z.re);
		FpSub(x.im, y.im, z.im);
	}

	internal void Fp2Neg(Fp2 x, Fp2 y) {
		FpNeg(x.re, y.re);
		FpNeg(x.im, y.im);
	}

	/* {@code fp2_mul}: (a + bi)(c + di) = (ac - bd) + ((a + b)(c + d) - ac - bd)i. */
	internal void Fp2Mul(Fp2 x, Fp2 y, Fp2 z) {
		Fp t0 = new Fp();
		Fp t1 = new Fp();
		Fp ac = new Fp();
		FpAdd(t0, y.re, y.im);
		FpAdd(t1, z.re, z.im);
		FpMul(t0, t0, t1);
		FpMul(t1, y.im, z.im);
		FpMul(ac, y.re, z.re);
		FpSub(x.im, t0, t1);
		FpSub(x.im, x.im, ac);
		FpSub(x.re, ac, t1);
	}

	/* {@code fp2_sqr}: (a + bi)^2 = (a + b)(a - b) + 2ab i. */
	internal void Fp2Sqr(Fp2 x, Fp2 y) {
		Fp sum = new Fp();
		Fp diff = new Fp();
		FpAdd(sum, y.re, y.im);
		FpSub(diff, y.re, y.im);
		FpMul(x.im, y.re, y.im);
		FpAdd(x.im, x.im, x.im);
		FpMul(x.re, sum, diff);
	}

	/*
	 * {@code fp2_mul_by_i}: x = -i * y when ctl == 0 and x = i * y when ctl == 1. As in C, x must not alias y when
	 * ctl == 1 (the real part is written before the imaginary part reads y).
	 */
	internal void Fp2MulByI(Fp2 x, Fp2 y, int ctl) {
		Fp t0 = new Fp();
		Fp t1 = new Fp();
		FpNeg(t0, y.re);
		FpNeg(t1, y.im);
		FpSelect(x.re, y.im, t1, -ctl);
		FpSelect(x.im, t0, y.re, -ctl);
	}

	/* {@code fp2_frob}: the Frobenius a + bi -> a - bi. */
	internal void Fp2Frob(Fp2 @out, Fp2 @in) {
		FpCopy(@out.re, @in.re);
		FpNeg(@out.im, @in.im);
	}

	/* {@code fp2_inv}: x = 1/x in place, and 0 for 0. */
	internal void Fp2Inv(Fp2 x) {
		Fp t0 = new Fp();
		Fp t1 = new Fp();
		FpSqr(t0, x.re);
		FpSqr(t1, x.im);
		FpAdd(t0, t0, t1);
		FpInv(t0);
		FpMul(x.re, x.re, t0);
		FpMul(x.im, x.im, t0);
		FpNeg(x.im, x.im);
		t0.Clear();
		t1.Clear();
	}

	/* {@code fp2_is_square}: whether the norm re^2 + im^2 is a square in GF(p). */
	internal int Fp2IsSquare(Fp2 x) {
		Fp t0 = new Fp();
		Fp t1 = new Fp();
		FpSqr(t0, x.re);
		FpSqr(t1, x.im);
		FpAdd(t0, t0, t1);
		return FpIsSquare(t0);
	}

	/*
	 * {@code fp2_sqrt}: a square root of a, in place, by the method of Aardal et al. (eprint 2024/1563) exactly as the
	 * C code computes it, without normalising the sign of the root. The result for a non-square is whatever the same
	 * steps produce.
	 */
	internal void Fp2Sqrt(Fp2 a) {
		Fp x0 = new Fp();
		Fp x1 = new Fp();
		Fp t0 = new Fp();
		Fp t1 = new Fp();
		// x0 = delta = sqrt(a0^2 + a1^2)
		FpSqr(x0, a.re);
		FpSqr(x1, a.im);
		FpAdd(x0, x0, x1);
		FpSqrt(x0);
		// if a1 = 0, delta may be -a0, which would make x0 = 0 below: restore delta = a0
		FpSelect(x0, x0, a.re, FpIsZero(a.im));
		// x0 = delta + a0, t0 = 2 * x0
		FpAdd(x0, x0, a.re);
		FpAdd(t0, x0, x0);
		// x1 = t0^((p-3)/4)
		FpExp3Div4(x1, t0);
		// x0 = x0 * x1, x1 = x1 * a1, t1 = (2 x0)^2
		FpMul(x0, x0, x1);
		FpMul(x1, x1, a.im);
		FpAdd(t1, x0, x0);
		FpSqr(t1, t1);
		// if t1 = t0 the root is x0 + x1 i, otherwise x1 - x0 i
		FpSub(t0, t0, t1);
		int eq = FpIsZero(t0);
		FpNeg(t1, x0);
		FpCopy(t0, x1);
		FpSelect(a.re, t0, x0, eq);
		FpSelect(a.im, t1, x1, eq);
		x0.Clear();
		x1.Clear();
		t0.Clear();
		t1.Clear();
	}

	/* {@code fp2_sqrt_verify}: a = sqrt(a) in place; returns 0xFFFFFFFF when the result squares to the input. */
	internal int Fp2SqrtVerify(Fp2 a) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2Copy(t0, a);
		Fp2Sqrt(a);
		Fp2Sqr(t1, a);
		int eq = Fp2IsEqual(t0, t1);
		t0.Clear();
		t1.Clear();
		return eq;
	}

	internal void Fp2Half(Fp2 x, Fp2 y) {
		FpHalf(x.re, y.re);
		FpHalf(x.im, y.im);
	}

	/*
	 * {@code fp2_batched_inv}: inverts x[0..len) in place with one field inversion (Montgomery's trick). As in C, a
	 * zero element makes every output zero.
	 */
	internal void Fp2BatchedInv(Fp2[] x, int len) {
		Fp2[] t1 = new Fp2[len];
		Fp2[] t2 = new Fp2[len];
		for (int i = 0; i < len; i++) {
			t1[i] = new Fp2();
			t2[i] = new Fp2();
		}
		Fp2 inverse = new Fp2();
		// t1 = x0, x0 x1, ..., x0 x1 ... x(n-1)
		Fp2Copy(t1[0], x[0]);
		for (int i = 1; i < len; i++) {
			Fp2Mul(t1[i], t1[i - 1], x[i]);
		}
		// inverse = 1 / (x0 x1 ... x(n-1))
		Fp2Copy(inverse, t1[len - 1]);
		Fp2Inv(inverse);
		// t2 = 1 / (x0 ... x(n-1)), 1 / (x0 ... x(n-2)), ..., 1 / x0
		Fp2Copy(t2[0], inverse);
		for (int i = 1; i < len; i++) {
			Fp2Mul(t2[i], t2[i - 1], x[len - i]);
		}
		Fp2Copy(x[0], t2[len - 1]);
		for (int i = 1; i < len; i++) {
			Fp2Mul(x[i], t1[i - 1], t2[len - i - 1]);
		}
		for (int i = 0; i < len; i++) {
			t1[i].Clear();
			t2[i].Clear();
		}
		inverse.Clear();
	}

	/*
	 * {@code fp2_pow_vartime}: out = x^exp for exp >= 0, by square and multiply over the bits of exp. As in C this is
	 * not constant time and takes only public exponents. The C function also squares over the leading zero bits of
	 * its digit array, which does not change the result.
	 */
	internal void Fp2PowVartime(Fp2 @out, Fp2 x, BigInteger exp) {
		Fp2 acc = new Fp2();
		Fp2Copy(acc, x);
		Fp2SetOne(@out);
		int bits = exp.BitLength();
		for (int i = 0; i < bits; i++) {
			if (exp.TestBit(i)) {
				Fp2Mul(@out, @out, acc);
			}
			Fp2Sqr(acc, acc);
		}
		acc.Clear();
	}

	/* {@code fp2_encode}: re then im, {@link #encodedBytes} little-endian bytes each. */
	internal void Fp2Encode(byte[] dst, int off, Fp2 a) {
		FpEncode(dst, off, a.re);
		FpEncode(dst, off + encodedBytes, a.im);
	}

	/* {@code fp2_decode}: decodes each half as {@link #fpDecode} does and returns the AND of the two masks. */
	internal int Fp2Decode(Fp2 d, byte[] src, int off) {
		int re = FpDecode(d.re, src, off);
		int im = FpDecode(d.im, src, off + encodedBytes);
		return re & im;
	}

	internal void Fp2Select(Fp2 d, Fp2 a0, Fp2 a1, int ctl) {
		FpSelect(d.re, a0.re, a1.re, ctl);
		FpSelect(d.im, a0.im, a1.im, ctl);
	}

	internal void Fp2Cswap(Fp2 a, Fp2 b, int ctl) {
		FpCswap(a.re, b.re, ctl);
		FpCswap(a.im, b.im, ctl);
	}

	/*
	 * {@code fp2_less_than}: 0xFFFFFFFF when x1 &lt; x2 as little-endian integers of their encodings re || im, that is
	 * when im(x1) &lt; im(x2), or the imaginary parts are equal and re(x1) &lt; re(x2). Every radix limb of a
	 * canonical value is below 2^r, so the borrow of x1 - x2 over the limbs of the canonical values, re then im, gives
	 * what C's byte loop gives.
	 */
	internal int Fp2LessThan(Fp2 x1, Fp2 x2) {
		int[] a = new int[nl];
		int[] b = new int[nl];
		long borrow = 0;
		Value(a, x1.re.v);
		Value(b, x2.re.v);
		for (int i = 0; i < nl; i++) {
			borrow += (long)a[i] - b[i];
			borrow >>= r;
		}
		Value(a, x1.im.v);
		Value(b, x2.im.v);
		for (int i = 0; i < nl; i++) {
			borrow += (long)a[i] - b[i];
			borrow >>= r;
		}
		return (int)borrow;
	}
}
