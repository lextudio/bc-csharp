namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/// <summary>
/// Integer arithmetic with the reference implementation's bounds: port of <c>src/mp/ref/lvlx/mp.c</c> and of the
/// probable-prime test in <c>src/mp/ref/include/primality_test.h</c>.
/// </summary>
/// <remarks>
/// <para>
/// The values are <c>BigInteger</c>s; what is ported is the <c>bitlen</c> bound every C operation attaches to its
/// result, and the fixed-width wrap-around where there is one, because the integer sampler draws
/// <c>ceil((bitlen(b) + 64) / 8)</c> bytes for an upper end b: one bit of bound too many or too few and every later
/// random choice shifts. The rules, each from the C function of the same name:
/// </para>
/// <list type="bullet">
/// <item><description>a sum or difference has bound max + 1, a product the sum of the bounds minus 1, both capped at
/// <c>IBZ_MAX_BITS</c>, where the value wraps modulo 2^<c>IBZ_MAX_BITS</c> as the limb array does;</description></item>
/// <item><description>a quotient keeps the dividend's bound, a remainder the divisor's, a shift adds or subtracts its amount;</description></item>
/// <item><description><c>ibz_set_bound</c> and <c>ibz_set_bound_ct</c> truncate to the new bound as a signed integer,
/// -2^(bitlen - 1) included;</description></item>
/// <item><description>results the C code builds directly (a gcd, a modular inverse, a square root) get the bound it gives them.</description></item>
/// </list>
/// <para>
/// Where the result is not unique the C algorithm is followed: the Bezout coefficients of <c>xgcd</c> are those of
/// the classical extended Euclidean algorithm (the C Lehmer variant takes the same quotients), the square root modulo
/// a prime p = 1 mod 4 is Tonelli-Shanks with a random non-residue from the "def" stream, and the probable-prime test
/// draws its extra Miller-Rabin witnesses from that stream. <c>div2exp</c> rounds towards minus infinity, as the
/// documentation of <c>ibz_div_2exp</c> specifies.
/// </para>
/// <para>
/// This is the arithmetic of the parts that are not constant time. The constant-time functions the lattice reductions
/// use (<c>ibz_*_ct</c>, the bounded products and sums, the window extraction) are in <see cref="MpCt"/>.
/// </para>
/// </remarks>
internal sealed partial class Mp {
	/// <summary><c>ibz_const_zero</c> .. <c>ibz_const_three</c>: read only.</summary>
	internal static readonly Ibz CONST_ZERO = new Ibz(BigIntegers.Zero, 1);

	internal static readonly Ibz CONST_ONE = new Ibz(BigIntegers.One, 2);

	internal static readonly Ibz CONST_TWO = new Ibz(BigIntegers.Two, 3);

	internal static readonly Ibz CONST_THREE = new Ibz(BigInteger.ValueOf(3), 3);

	/// <summary>The odd primes of the small-prime sieve of the probable-prime test, up to its bound.</summary>
	private static readonly int[] SIEVE_PRIMES = new int[] { 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509 };

	/// <summary>
	/// The sieve bound: 509 at every level, as <c>MODQBITS</c> = 64 * <c>IBZ_NLIMBS</c> - 1 is at least 1800.
	/// </summary>
	private const int SIEVE_BOUND = 509;

	/// <summary><c>qlapoty_jacobi_bases</c>.</summary>
	private static readonly int[] JACOBI_BASES = new int[] { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139 };

	/// <summary><c>IBZ_MAX_BITS</c>.</summary>
	internal readonly int maxBits;

	internal Mp(int maxBits) {
		this.maxBits = maxBits;
	}

	// ---- helpers ------------------------------------------------------------------------------------------------
	/// <summary><c>NUM_LIMBS(bitlen) * 64</c>: the width of the limbs a value of this bound occupies.</summary>
	internal static int LimbWidth(int bitlen) {
		return ((bitlen + 63) >>> 6) << 6;
	}

	/// <summary>x reduced to a two's complement integer of the given width.</summary>
	internal static BigInteger Wrap(BigInteger x, int bits) {
		if (x.BitLength() < bits) {
			return x;
		}
		BigInteger m = x.And(BigIntegers.One.ShiftLeft(bits).Subtract(BigIntegers.One));
		if (m.TestBit(bits - 1)) {
			m = m.Subtract(BigIntegers.One.ShiftLeft(bits));
		}
		return m;
	}

	// ---- initialisation and bounds --------------------------------------------------------------------------------
	/// <summary><c>ibz_set</c>: a = x truncated to bitlen (at most 32) bits; bitlen 0 means 1.</summary>
	internal void Set(Ibz a, int x, int bitlen) {
		bitlen += (bitlen == 0) ? 1 : 0;
		a.bitlen = JavaMath.Min(bitlen, 32);
		a.v = Wrap(BigInteger.ValueOf(x), a.bitlen);
	}

	/// <summary><c>ibz_copy</c>.</summary>
	internal void Copy(Ibz target, Ibz source) {
		target.v = source.v;
		target.bitlen = source.bitlen;
	}

	/// <summary><c>ibz_swap</c>.</summary>
	internal void Swap(Ibz a, Ibz b) {
		BigInteger t = a.v;
		int tb = a.bitlen;
		a.v = b.v;
		a.bitlen = b.bitlen;
		b.v = t;
		b.bitlen = tb;
	}

	/// <summary>
	/// <c>ibz_set_bound</c>: a larger bound keeps the value, a smaller one truncates it to that many bits as a signed
	/// integer; a bound of 0 means 1.
	/// </summary>
	internal void SetBound(Ibz a, int bitlen) {
		bitlen = JavaMath.Min(JavaMath.Max(bitlen, 0), maxBits);
		if (bitlen == a.bitlen) {
			return;
		}
		if (bitlen > a.bitlen) {
			a.bitlen = bitlen;
		}
		else {
			a.bitlen = bitlen + (bitlen == 0 ? 1 : 0);
			a.v = Wrap(a.v, a.bitlen);
		}
	}

	/// <summary>
	/// <c>ibz_set_bound_ct</c>: the same result as <c>setBound</c>, and not constant time here; the constant-time
	/// version is <c>MpCt.setBoundCt</c>.
	/// </summary>
	internal void SetBoundCt(Ibz a, int bitlen) {
		SetBound(a, bitlen);
	}

	/// <summary><c>ibz_copy_bits</c>: target = the low bits bits of the non-negative x, with bound bits + 1.</summary>
	internal void CopyBits(Ibz target, BigInteger x, int bits) {
		target.v = x.And(BigIntegers.One.ShiftLeft(bits).Subtract(BigIntegers.One));
		target.bitlen = bits + 1;
	}

	/// <summary><c>ibz_get</c>: the value modulo 2^32, as a signed 32-bit integer.</summary>
	internal static int Get(Ibz i) {
		return i.v.IntValue();
	}

	// ---- arithmetic -------------------------------------------------------------------------------------------------
	/// <summary><c>ibz_add</c>.</summary>
	internal void Add(Ibz sum, Ibz a, Ibz b) {
		int n = JavaMath.Min(JavaMath.Max(a.bitlen, b.bitlen) + 1, maxBits);
		sum.v = Wrap(a.v.Add(b.v), LimbWidth(n));
		sum.bitlen = n;
	}

	/// <summary><c>ibz_sub</c>.</summary>
	internal void Sub(Ibz diff, Ibz a, Ibz b) {
		int n = JavaMath.Min(JavaMath.Max(a.bitlen, b.bitlen) + 1, maxBits);
		diff.v = Wrap(a.v.Subtract(b.v), LimbWidth(n));
		diff.bitlen = n;
	}

	/// <summary><c>ibz_mul</c>.</summary>
	internal void Mul(Ibz prod, Ibz a, Ibz b) {
		int n = JavaMath.Min(a.bitlen + b.bitlen - 1, maxBits);
		prod.v = Wrap(a.v.Multiply(b.v), LimbWidth(n));
		prod.bitlen = n;
	}

	/// <summary><c>ibz_neg</c>.</summary>
	internal void Neg(Ibz neg, Ibz a) {
		neg.v = Wrap(a.v.Negate(), LimbWidth(a.bitlen));
		neg.bitlen = a.bitlen;
	}

	/// <summary><c>ibz_cneg</c>: out = -a if cond, else a.</summary>
	internal void Cneg(Ibz @out, Ibz a, bool cond) {
		if (cond) {
			Neg(@out, a);
		}
		else {
			Copy(@out, a);
		}
	}

	/// <summary><c>ibz_abs</c>.</summary>
	internal void Abs(Ibz abs, Ibz a) {
		Cneg(abs, a, a.v.Signum() < 0);
	}

	/// <summary>
	/// <c>ibz_div</c>: the quotient rounded towards zero, with the dividend's bound, and the remainder, with the sign
	/// of the dividend and the divisor's bound. q and r must differ; either may alias an input.
	/// </summary>
	internal void Div(Ibz q, Ibz r, Ibz a, Ibz b) {
		BigInteger[] qr = a.v.Abs().DivideAndRemainder(b.v.Abs());
		bool aNeg = a.v.Signum() < 0;
		bool bNeg = b.v.Signum() < 0;
		int qBits = a.bitlen;
		int rBits = b.bitlen;
		BigInteger qv = (aNeg != bNeg) ? qr[0].Negate() : qr[0];
		BigInteger rv = aNeg ? qr[1].Negate() : qr[1];
		q.v = Wrap(qv, LimbWidth(qBits));
		q.bitlen = qBits;
		r.v = Wrap(rv, LimbWidth(rBits));
		r.bitlen = rBits;
	}

	/// <summary><c>ibz_div_2exp</c>: floor(a / 2^e), bound a's minus e (at least 1).</summary>
	internal void Div2exp(Ibz quotient, Ibz a, int e) {
		int bits = a.bitlen;
		quotient.v = a.v.ShiftRight(e);
		quotient.bitlen = (e == 0) ? bits : (e < bits ? bits - e : 1);
	}

	/// <summary><c>ibz_mul_2exp</c>: a * 2^e, bound a's plus e (capped, wrapping).</summary>
	internal void Mul2exp(Ibz product, Ibz a, int e) {
		if (e == 0) {
			Copy(product, a);
			return;
		}
		int @out = JavaMath.Min(a.bitlen + e, maxBits);
		product.v = Wrap(a.v.ShiftLeft(e), LimbWidth(@out));
		product.bitlen = @out;
	}

	/// <summary><c>ibz_two_adic</c>: the index of the lowest set bit, 0 for 0.</summary>
	internal static int TwoAdic(Ibz pow) {
		int l = pow.v.LowestSetBit;
		return l < 0 ? 0 : l;
	}

	/// <summary>
	/// <c>ibz_mod</c>: a mod |b| in [0, |b|), bound b's, or b's plus 1 when a is negative and not divisible by b (the
	/// C code adds |b| to a negative remainder). r may alias a, not b.
	/// </summary>
	internal void Mod(Ibz r, Ibz a, Ibz b) {
		BigInteger rem = a.v.Abs().Mod(b.v.Abs());
		bool aNeg = a.v.Signum() < 0;
		bool bNeg = b.v.Signum() < 0;
		r.bitlen = b.bitlen;
		r.v = aNeg ? rem.Negate() : rem;
		if (r.v.Signum() < 0) {
			if (bNeg) {
				Sub(r, r, b);
			}
			else {
				Add(r, r, b);
			}
		}
	}

	/// <summary><c>ibz_mod2exp</c>: a mod 2^e in [0, 2^e), bound e + 1.</summary>
	internal void Mod2exp(Ibz r, Ibz a, int e) {
		r.v = a.v.And(BigIntegers.One.ShiftLeft(e).Subtract(BigIntegers.One));
		r.bitlen = e + 1;
	}

	/// <summary><c>ibz_divides</c>: whether b divides a.</summary>
	internal bool Divides(Ibz a, Ibz b) {
		return a.v.Mod(b.v.Abs()).Signum() == 0;
	}

	// ---- comparisons ------------------------------------------------------------------------------------------------
	/// <summary><c>ibz_cmp</c>: -1, 0 or 1.</summary>
	internal static int Cmp(Ibz a, Ibz b) {
		return a.v.CompareTo(b.v);
	}

	/// <summary><c>ibz_cmp_int32</c>.</summary>
	internal static int CmpInt32(Ibz x, int y) {
		return x.v.CompareTo(BigInteger.ValueOf(y));
	}

	/// <summary><c>ibz_is_zero</c>.</summary>
	internal static bool IsZero(Ibz x) {
		return x.v.Signum() == 0;
	}

	/// <summary><c>ibz_is_one</c>.</summary>
	internal static bool IsOne(Ibz x) {
		return x.v.Equals(BigIntegers.One);
	}

	/// <summary><c>ibz_is_positive</c>: x &gt;= 0.</summary>
	internal static bool IsPositive(Ibz x) {
		return x.v.Signum() >= 0;
	}

	/// <summary><c>ibz_is_even</c>.</summary>
	internal static bool IsEven(Ibz x) {
		return !x.v.TestBit(0);
	}

	/// <summary><c>ibz_is_odd</c>.</summary>
	internal static bool IsOdd(Ibz x) {
		return x.v.TestBit(0);
	}

	/// <summary><c>ibz_bitsize</c>: ceil(log2(|a| + 1)).</summary>
	internal static int Bitsize(Ibz a) {
		return a.v.Abs().BitLength();
	}

	// ---- sampling ---------------------------------------------------------------------------------------------------
	/// <summary>
	/// <c>ibz_rand_interval_with_domain</c>: a uniform-ish value in [a, b] from the stream, with b's bound. It reads
	/// ceil((bitlen(b) + 64) / 8) bytes, keeps the low bitlen(b) + 64 bits t of their little-endian value and returns
	/// a + (t mod (b - a + 1)); the C code draws again in the negligible case that t + b - a + 1 overflows those bits.
	/// </summary>
	internal void RandInterval(Ibz rand, Ibz a, Ibz b, SQIsignPrng.Domain domain) {
		Ibz bma = new Ibz();
		Sub(bma, b, a);
		Add(bma, bma, CONST_ONE);
		int numbits = b.bitlen + 64;
		int numbytes = (numbits + 7) / 8;
		byte[] buf = new byte[numbytes];
		BigInteger t;
		while (true) {
			domain.RandomBytes(buf, 0, numbytes);
			t = SQIsignEncode.DecodeDigits(buf, 0, numbytes).And(BigIntegers.One.ShiftLeft(numbits).Subtract(BigIntegers.One));
			if (t.Add(bma.v).BitLength() <= numbits) {
				break;
			}
		}
		Arrays.Fill(buf, unchecked((byte)(0)));
		Ibz tt = new Ibz(t.Mod(bma.v), bma.bitlen);
		Add(rand, a, tt);
		SetBound(rand, b.bitlen);
	}

	/// <summary>
	/// <c>ibz_rand_interval_minm_m_with_domain</c>: a value in [-m, m] with bound 32 (13 bytes per draw).
	/// </summary>
	internal void RandIntervalMinmM(Ibz rand, int m, SQIsignPrng.Domain domain) {
		Ibz mm = new Ibz();
		Set(mm, m, 32);
		Add(mm, mm, mm);
		RandInterval(rand, CONST_ZERO, mm, domain);
		Set(mm, m, 32);
		Sub(rand, rand, mm);
		SetBound(rand, 32);
	}

	// ---- number theory ----------------------------------------------------------------------------------------------
	/// <summary>
	/// <c>ibz_gcd</c>: the non-negative gcd, bound the larger input bound (gcd(0, 0) = 0 with bound 1).
	/// </summary>
	internal void Gcd(Ibz gcd, Ibz a, Ibz b) {
		if (a.v.Signum() == 0 && b.v.Signum() == 0) {
			Set(gcd, 0, 0);
			return;
		}
		int n = JavaMath.Max(a.bitlen, b.bitlen);
		gcd.v = a.v.Gcd(b.v);
		gcd.bitlen = n;
	}

	/// <summary>
	/// <c>ibz_xgcd</c>: gcd = u a + v b with the coefficients of the classical extended Euclidean algorithm on |a|,
	/// |b| (the larger first, |a| on a tie), signed by a and b. The gcd has the larger input bound, the coefficients
	/// the tight bound bitsize + 1. Outputs may alias inputs.
	/// </summary>
	internal void Xgcd(Ibz gcd, Ibz u, Ibz v, Ibz a, Ibz b) {
		int n = JavaMath.Max(a.bitlen, b.bitlen);
		bool aNeg = a.v.Signum() < 0;
		bool bNeg = b.v.Signum() < 0;
		BigInteger absA = a.v.Abs();
		BigInteger absB = b.v.Abs();
		BigInteger ru;
		BigInteger rv;
		BigInteger cuA;
		BigInteger cuB;
		BigInteger cvA;
		BigInteger cvB;
		if (absA.CompareTo(absB) >= 0) {
			ru = absA;
			rv = absB;
			cuA = BigIntegers.One;
			cuB = BigIntegers.Zero;
			cvA = BigIntegers.Zero;
			cvB = BigIntegers.One;
		}
		else {
			ru = absB;
			rv = absA;
			cuA = BigIntegers.Zero;
			cuB = BigIntegers.One;
			cvA = BigIntegers.One;
			cvB = BigIntegers.Zero;
		}
		while (rv.Signum() != 0) {
			BigInteger[] qr = ru.DivideAndRemainder(rv);
			BigInteger nA = cuA.Subtract(qr[0].Multiply(cvA));
			BigInteger nB = cuB.Subtract(qr[0].Multiply(cvB));
			cuA = cvA;
			cuB = cvB;
			cvA = nA;
			cvB = nB;
			ru = rv;
			rv = qr[1];
		}
		gcd.v = ru;
		gcd.bitlen = n;
		u.v = aNeg ? cuA.Negate() : cuA;
		u.bitlen = cuA.Abs().BitLength() + 1;
		v.v = bNeg ? cuB.Negate() : cuB;
		v.bitlen = cuB.Abs().BitLength() + 1;
	}

	/// <summary>
	/// <c>ibz_invmod</c>: inv = the extended-Euclid coefficient of a, reduced into [0, mod) by <c>mod</c>; returns
	/// whether gcd(a, mod) = 1 (when it is not, inv is that coefficient reduced, as in C). inv may alias a.
	/// </summary>
	internal bool Invmod(Ibz inv, Ibz a, Ibz mod) {
		bool aNeg = a.v.Signum() < 0;
		BigInteger absA = a.v.Abs();
		BigInteger m = mod.v;
		BigInteger u;
		BigInteger v;
		BigInteger cu;
		BigInteger cv;
		if (absA.CompareTo(m) >= 0) {
			u = absA;
			v = m;
			cu = BigIntegers.One;
			cv = BigIntegers.Zero;
		}
		else {
			u = m;
			v = absA;
			cu = BigIntegers.Zero;
			cv = BigIntegers.One;
		}
		while (v.Signum() != 0) {
			BigInteger[] qr = u.DivideAndRemainder(v);
			BigInteger ncv = cu.Subtract(qr[0].Multiply(cv));
			cu = cv;
			cv = ncv;
			u = v;
			v = qr[1];
		}
		BigInteger c = aNeg ? cu.Negate() : cu;
		Ibz coeff = new Ibz(c, c.Abs().BitLength() + 1);
		Mod(inv, coeff, mod);
		return u.Equals(BigIntegers.One);
	}

	/// <summary>
	/// <c>ibz_crt</c>: x in [0, m1 m2) with x = a1 mod m1, x = a2 mod m2, step by step as in C. x may alias m1.
	/// </summary>
	internal void Crt(Ibz x, Ibz a1, Ibz a2, Ibz m1, Ibz m2) {
		Ibz u = new Ibz();
		Invmod(u, m1, m2);
		Ibz diff = new Ibz();
		Ibz prod = new Ibz();
		Ibz r = new Ibz();
		Sub(diff, a2, a1);
		Mul(prod, diff, u);
		Mod(r, prod, m2);
		Ibz x0 = new Ibz();
		Mul(prod, m1, r);
		Add(x0, a1, prod);
		Mul(prod, m1, m2);
		Mod(x, x0, prod);
	}

	/// <summary>
	/// <c>ibz_legendre</c>: the Jacobi symbol (a/p) for odd p &gt; 0 and 0 &lt;= a, by the binary algorithm of the C
	/// code. Where the C loop would not end (a common factor), this returns 0.
	/// </summary>
	internal static int Legendre(Ibz a, Ibz p) {
		if (a.v.Signum() == 0) {
			return 0;
		}
		BigInteger u = a.v;
		BigInteger v = p.v;
		bool sym = true;
		while (!u.Equals(BigIntegers.One)) {
			if (u.Signum() == 0) {
				return 0;
			}
			int u4 = u.IntValue() & 3;
			if (u4 == 0) {
				u = u.ShiftRight(2);
				continue;
			}
			if (u4 == 2) {
				u = u.ShiftRight(1);
				int v8 = v.IntValue() & 7;
				if (v8 == 3 || v8 == 5) {
					sym = !sym;
				}
				continue;
			}
			if (u.CompareTo(v) >= 0) {
				u = u.Subtract(v);
				continue;
			}
			if (u4 == 3 && (v.IntValue() & 3) == 3) {
				sym = !sym;
			}
			BigInteger w = u;
			u = v;
			v = w;
		}
		return sym ? 1 : -1;
	}

	/// <summary>
	/// <c>ibz_invmat</c>: the 2x2 matrix [[r1, r2], [s1, s2]] replaced by its inverse modulo 2^e, entries in [0, 2^e)
	/// with bound e + 1; returns whether the determinant is odd (the entries are computed either way, as in C).
	/// </summary>
	internal bool Invmat(Ibz r1, Ibz r2, Ibz s1, Ibz s2, int e) {
		BigInteger a = r1.v;
		BigInteger b = r2.v;
		BigInteger c = s1.v;
		BigInteger d = s2.v;
		BigInteger det = a.Multiply(d).Subtract(b.Multiply(c));
		bool exists = det.TestBit(0);
		BigInteger inv = Invmod2e(det, e);
		BigInteger mask = BigIntegers.One.ShiftLeft(e).Subtract(BigIntegers.One);
		r1.v = d.Multiply(inv).And(mask);
		r2.v = b.Negate().Multiply(inv).And(mask);
		s1.v = c.Negate().Multiply(inv).And(mask);
		s2.v = a.Multiply(inv).And(mask);
		r1.bitlen = e + 1;
		r2.bitlen = e + 1;
		s1.bitlen = e + 1;
		s2.bitlen = e + 1;
		return exists;
	}

	/// <summary>
	/// <c>ibz_invmod_2e</c>: the Newton-Hensel iteration x = x (2 - a x) mod 2^next, run even for even a.
	/// </summary>
	private static BigInteger Invmod2e(BigInteger a, int e) {
		if (e == 0) {
			return BigIntegers.Zero;
		}
		BigInteger x = BigIntegers.One;
		int prec = 1;
		while (prec < e) {
			int next = JavaMath.Min(2 * prec, e);
			BigInteger t = BigIntegers.Two.Subtract(a.Multiply(x));
			x = x.Multiply(t).And(BigIntegers.One.ShiftLeft(next).Subtract(BigIntegers.One));
			prec = next;
		}
		return x.And(BigIntegers.One.ShiftLeft(e).Subtract(BigIntegers.One));
	}

	/// <summary>
	/// <c>ibz_sqrt_floor</c>: floor(sqrt(a)) for a &gt;= 0, with bound ceil(bitsize(a) / 2) + 1 (1 for a = 0). sqrt may
	/// alias a.
	/// </summary>
	internal void SqrtFloor(Ibz sqrt, Ibz a) {
		int b = a.v.BitLength();
		if (b == 0) {
			Set(sqrt, 0, 1);
			return;
		}
		sqrt.v = Isqrt(a.v);
		sqrt.bitlen = (b + 1) / 2 + 1;
	}

	/// <summary>floor(sqrt(n)) for n &gt; 0 by Newton's iteration from above.</summary>
	internal static BigInteger Isqrt(BigInteger n) {
		BigInteger x = BigIntegers.One.ShiftLeft((n.BitLength() + 1) / 2);
		while (true) {
			BigInteger y = x.Add(n.Divide(x)).ShiftRight(1);
			if (y.CompareTo(x) >= 0) {
				return x;
			}
			x = y;
		}
	}

	/// <summary>
	/// <c>ibz_sqrt_mod_p</c>: a square root of a modulo the odd prime p, in [0, p), with p's bound; returns whether a
	/// is a square. For p = 3 mod 4 the root is a^((p+1)/4), written even when a is not a square. For p = 1 mod 4 it is
	/// Tonelli-Shanks with a non-residue drawn from def, nothing is written on failure, and a = 0 fails, as in C.
	/// sqrt may alias a.
	/// </summary>
	internal bool SqrtModP(Ibz sqrt, Ibz a, Ibz p, SQIsignPrng.Domain def) {
		int low = Get(p) & 3;
		int pBits = p.bitlen;
		if (low == 3) {
			BigInteger e = p.v.Add(BigIntegers.One).ShiftRight(2);
			BigInteger s = a.v.ModPow(e, p.v);
			bool ok = s.Multiply(s).Mod(p.v).Equals(a.v.Mod(p.v));
			sqrt.v = s;
			sqrt.bitlen = pBits;
			return ok;
		}
		if (low != 1) {
			return false;
		}
		Ibz pm1 = new Ibz();
		Ibz q = new Ibz();
		Ibz qp1o2 = new Ibz();
		Ibz z = new Ibz();
		Sub(pm1, p, CONST_ONE);
		int s_1 = TwoAdic(pm1);
		Div2exp(q, pm1, s_1);
		Add(qp1o2, q, CONST_ONE);
		Div2exp(qp1o2, qp1o2, 1);
		do {
			RandInterval(z, CONST_ONE, pm1, def);
		} while (Legendre(z, p) != -1);
		BigInteger P = p.v;
		BigInteger c = z.v.ModPow(q.v, P);
		BigInteger t = a.v.ModPow(q.v, P);
		BigInteger R = a.v.ModPow(qp1o2.v, P);
		int M = s_1;
		while (!t.Equals(BigIntegers.One)) {
			BigInteger tmp = t;
			int i = 0;
			while (!tmp.Equals(BigIntegers.One)) {
				tmp = tmp.Multiply(tmp).Mod(P);
				i++;
				if (i >= M) {
					return false;
				}
			}
			BigInteger b = c;
			for (int k = 0; k < M - i - 1; k++) {
				b = b.Multiply(b).Mod(P);
			}
			R = R.Multiply(b).Mod(P);
			BigInteger bsq = b.Multiply(b).Mod(P);
			t = t.Multiply(bsq).Mod(P);
			c = bsq;
			M = i;
		}
		sqrt.v = R;
		sqrt.bitlen = pBits;
		return true;
	}

	/// <summary>
	/// <c>ibz_sqrt_m1_mod_verified</c>: for n = 1 mod 4, res = a^((n-1)/4) mod n with a the first of 34 small bases
	/// with (n/a) = -1; returns whether res^2 = -1 mod n (res, with n's bound, is written only then).
	/// </summary>
	internal static bool SqrtM1ModVerified(Ibz res, Ibz n) {
		int a = FindJacobiMinusOne(n.v);
		if (a == 0) {
			return false;
		}
		BigInteger N = n.v;
		BigInteger x = BigInteger.ValueOf(a).ModPow(N.ShiftRight(2), N);
		if (!x.Multiply(x).Add(BigIntegers.One).Mod(N).Equals(BigIntegers.Zero)) {
			return false;
		}
		res.v = x;
		res.bitlen = n.bitlen;
		return true;
	}

	/// <summary><c>qlapoty_find_jacobi_minus_one</c>: the first base a with (n/a) = -1, or 0.</summary>
	private static int FindJacobiMinusOne(BigInteger n) {
		for (int i = 0; i < JACOBI_BASES.Length; i++) {
			int a = JACOBI_BASES[i];
			if (a == 2) {
				if ((n.IntValue() & 7) == 5) {
					return 2;
				}
				continue;
			}
			// a is an odd prime here, so the Jacobi symbol (n mod a / a) is the Legendre symbol (n/a), 0 if a | n
			if (JacobiSmall(n.Mod(BigInteger.ValueOf(a)).LongValue(), a) == -1) {
				return a;
			}
		}
		return 0;
	}

	// ---- the probable-prime test (primality_test.h) -------------------------------------------------------------
	/// <summary>
	/// <c>ibz_probab_prime</c>: sieve, strong Miller-Rabin to base 2, strong Lucas-Selfridge, then max(reps - 24, 0)
	/// strong Miller-Rabin rounds with witnesses drawn from def in [2, n - 2]. A positive n's bound is first tightened
	/// to bitsize + 1, which sets the size of those draws.
	/// </summary>
	internal bool ProbabPrime(Ibz n, int reps, SQIsignPrng.Domain def) {
		Ibz arg = n;
		if (IsPositive(n)) {
			int actual = Bitsize(n);
			if (actual + 1 < n.bitlen) {
				arg = new Ibz();
				CopyBits(arg, n.v, actual);
			}
		}
		return Bpsw(arg, reps, def);
	}

	private bool Bpsw(Ibz n, int reps, SQIsignPrng.Domain def) {
		BigInteger N = n.v;
		if (N.CompareTo(BigIntegers.Two) < 0) {
			return false;
		}
		if (N.CompareTo(BigInteger.ValueOf(3)) <= 0) {
			return true;
		}
		if (!N.TestBit(0)) {
			return false;
		}
		bool small = N.BitLength() <= 32;
		for (int i = 0; i < SIEVE_PRIMES.Length; i++) {
			int q = SIEVE_PRIMES[i];
			if (N.Mod(BigInteger.ValueOf(q)).Signum() == 0) {
				if (small && N.IntValue() == q) {
					continue;
				}
				return false;
			}
		}
		if (small && N.LongValue() <= SIEVE_BOUND) {
			return true;
		}
		if (!MillerRabin(N, BigIntegers.Two)) {
			return false;
		}
		if (!StrongLucas(N)) {
			return false;
		}
		int extra = reps > 24 ? reps - 24 : 0;
		if (extra == 0) {
			return true;
		}
		Ibz nm2 = new Ibz();
		Sub(nm2, n, CONST_TWO);
		for (int r = 0; r < extra; r++) {
			Ibz a = new Ibz();
			RandInterval(a, CONST_TWO, nm2, def);
			if (!MillerRabin(N, a.v)) {
				return false;
			}
		}
		return true;
	}

	/// <summary><c>probprime_mr_round_internal</c>: one strong Miller-Rabin round to the base x.</summary>
	private static bool MillerRabin(BigInteger n, BigInteger x) {
		BigInteger nm1 = n.Subtract(BigIntegers.One);
		int s = nm1.LowestSetBit;
		BigInteger d = nm1.ShiftRight(s);
		BigInteger y = x.ModPow(d, n);
		if (y.Equals(BigIntegers.One) || y.Equals(nm1)) {
			return true;
		}
		for (int r = 1; r < s; r++) {
			y = y.Multiply(y).Mod(n);
			if (y.Equals(nm1)) {
				return true;
			}
			if (y.Equals(BigIntegers.One)) {
				return false;
			}
		}
		return false;
	}

	/// <summary>
	/// <c>probprime_strong_lucas_internal</c>: the strong Lucas-Selfridge test (P = 1, D = 5, -7, 9, ...).
	/// </summary>
	private static bool StrongLucas(BigInteger n) {
		BigInteger root = Isqrt(n);
		if (root.Multiply(root).Equals(n)) {
			return false;
		}
		long dAbs = 5;
		long Q;
		while (true) {
			long r = n.Mod(BigInteger.ValueOf(dAbs)).LongValue();
			if (r == 0) {
				return false;
			}
			int j = JacobiSmall(r, dAbs);
			if (j == 0) {
				return false;
			}
			if (j == -1) {
				Q = ((dAbs & 2) != 0) ? (dAbs >> 2) + 1 : -(dAbs >> 2);
				break;
			}
			dAbs += 2;
			if (dAbs > 1000001) {
				return false;
			}
		}
		BigInteger np1 = n.Add(BigIntegers.One);
		int s = np1.LowestSetBit;
		BigInteger d = np1.ShiftRight(s);
		BigInteger qMod = BigInteger.ValueOf(Q).Mod(n);
		BigInteger m2q = BigInteger.ValueOf(-2 * Q).Mod(n);
		BigInteger U = BigIntegers.One;
		BigInteger V = BigIntegers.One;
		BigInteger Qk = qMod;
		for (int pos = d.BitLength() - 2; pos >= 0; pos--) {
			U = U.Multiply(V).Mod(n);
			V = V.Multiply(V).Subtract(Qk.ShiftLeft(1)).Mod(n);
			Qk = Qk.Multiply(Qk).Mod(n);
			if (d.TestBit(pos)) {
				BigInteger oldU = U;
				U = Half(U.Add(V).Mod(n), n);
				V = U.Add(oldU.Multiply(m2q)).Mod(n);
				Qk = Qk.Multiply(qMod).Mod(n);
			}
		}
		if (U.Signum() == 0) {
			return true;
		}
		for (int r = 0; r < s; r++) {
			if (V.Signum() == 0) {
				return true;
			}
			if (r + 1 < s) {
				V = V.Multiply(V).Subtract(Qk.ShiftLeft(1)).Mod(n);
				Qk = Qk.Multiply(Qk).Mod(n);
			}
		}
		return false;
	}

	/// <summary>x / 2 modulo the odd n, for x in [0, n).</summary>
	private static BigInteger Half(BigInteger x, BigInteger n) {
		return (x.TestBit(0) ? x.Add(n) : x).ShiftRight(1);
	}

	/// <summary><c>probprime_jacobi_u64_internal</c>: the Jacobi symbol (a/n) for odd n.</summary>
	private static int JacobiSmall(long a, long n) {
		if (n == 0 || (n & 1) == 0) {
			return 0;
		}
		a %= n;
		int sign = 1;
		while (a != 0) {
			while ((a & 1) == 0) {
				a >>= 1;
				long r = n & 7;
				if (r == 3 || r == 5) {
					sign = -sign;
				}
			}
			long t = a;
			a = n;
			n = t;
			if ((a & 3) == 3 && (n & 3) == 3) {
				sign = -sign;
			}
			a %= n;
		}
		return n == 1 ? sign : 0;
	}
}
