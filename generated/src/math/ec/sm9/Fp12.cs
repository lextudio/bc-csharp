namespace Org.BouncyCastle.Math.EC.Sm9;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Nat = Org.BouncyCastle.Math.Raw.Nat;

/// <summary>
/// Element of F_p12 = F_p4[w]/(w^3 - v), i.e. w^3 = v, for SM9 (GM/T 0044.5-2016,
/// 1-2-4-12 tower). This is the pairing target group G_T. Written a + b*w + c*w^2
/// with a the low and c the high (w^2-coefficient) dimension, a, b, c in
/// <see cref="Fp4"/>. Immutable: its ninety-six limbs, a's, b's and then c's, are not changed once it is
/// made.
/// </summary>
/// <remarks>
/// The arithmetic is <see cref="Fp"/>'s, on fixed-width limbs, and runs the same instructions whatever the
/// values it is given; the static methods compute on elements held in int arrays, as <see cref="Fp4"/>'s
/// do. The products and squares form the products in F_q their formulas call for in full, as wide
/// values - see <c>Fp.WIDE</c> - add and subtract them into each of the twelve coefficients of their
/// result unreduced, and reduce each coefficient once.
/// </remarks>
public partial class Fp12 {
	internal const int SIZE = 3 * Fp4.SIZE;

	internal const int MUL_SCRATCH = 25 * Fp.WIDE + 2 * Fp4.SIZE + Fp4.MUL_WIDE_SCRATCH;

	internal const int SQR_SCRATCH = 21 * Fp.WIDE + Fp4.SIZE + Fp4.MUL_WIDE_SCRATCH;

	internal const int CYCLOTOMIC_SQR_SCRATCH = 25 * Fp.WIDE + Fp4.SQR_WIDE_SCRATCH;

	internal const int MUL_SPARSE_SCRATCH = 21 * Fp.WIDE + 2 * Fp4.SIZE + Fp4.MUL_WIDE_SCRATCH;

	internal const int COMPRESSED_SIZE = 4 * Fp2.SIZE;

	internal const int COMPRESSED_SQR_SCRATCH = 17 * Fp.WIDE + 2 * Fp2.SIZE + Fp2.MUL_WIDE_SCRATCH;

	internal static readonly Fp12 ONE;

	internal readonly int[] limbs;

	// the tables powSecureFixedBase reads, made from this element on the first call and kept - see
	// combTables()
	private volatile int[][] combTables;

	internal Fp12(Fp4 a, Fp4 b, Fp4 c) {
		limbs = new int[SIZE];
		JavaSystem.Arraycopy(a.limbs, 0, limbs, 0, Fp4.SIZE);
		JavaSystem.Arraycopy(b.limbs, 0, limbs, Fp4.SIZE, Fp4.SIZE);
		JavaSystem.Arraycopy(c.limbs, 0, limbs, 2 * Fp4.SIZE, Fp4.SIZE);
	}

	internal Fp12(int[] limbs) {
		this.limbs = limbs;
	}

	//    Fp12 add(Fp12 o)
	//    {
	//        int[] z = new int[SIZE];
	//        for (int i = 0; i < SIZE; i += Fp4.SIZE)
	//        {
	//            Fp4.add(limbs, i, o.limbs, i, z, i);
	//        }
	//        return new Fp12(z);
	//    }
	//    Fp12 subtract(Fp12 o)
	//    {
	//        int[] z = new int[SIZE];
	//        for (int i = 0; i < SIZE; i += Fp4.SIZE)
	//        {
	//            Fp4.sub(limbs, i, o.limbs, i, z, i);
	//        }
	//        return new Fp12(z);
	//    }
	//    Fp12 negate()
	//    {
	//        int[] z = new int[SIZE];
	//        for (int i = 0; i < SIZE; i += Fp.SIZE)
	//        {
	//            Fp.neg(limbs, i, z, i);
	//        }
	//        return new Fp12(z);
	//    }
	public virtual Fp12 Multiply(Fp12 o) {
		return Multiply(o, new int[MUL_SCRATCH]);
	}

	// this * o on the scratch t, of MUL_SCRATCH limbs, which a caller taking one product or square
	// after another makes once for all of them
	internal virtual Fp12 Multiply(Fp12 o, int[] t) {
		int[] z = new int[SIZE];
		Mul(limbs, 0, o.limbs, 0, z, 0, t, 0);
		return new Fp12(z);
	}

	//    /**
	//     * this * (l0 + l2 w^2) for l0 in F_p4 and l2 in F_p2, the shape of the Miller loop's line
	//     * values, which have neither a w term nor a v w^2 term - see {@link #mulSparse}.
	//     */
	//    Fp12 multiplySparse(Fp4 l0, Fp2 l2)
	//    {
	//        int[] z = new int[SIZE];
	//        mulSparse(limbs, 0, l0.limbs, 0, l2.limbs, 0, z, 0, new int[MUL_SPARSE_SCRATCH], 0);
	//        return new Fp12(z);
	//    }
	//    Fp12 square()
	//    {
	//        int[] z = new int[SIZE];
	//        sqr(limbs, 0, z, 0, new int[SQR_SCRATCH], 0);
	//        return new Fp12(z);
	//    }
	/// <summary>
	/// The square of an element of the cyclotomic subgroup, the subgroup of F_p12^* of order
	/// q^4 - q^2 + 1, which holds G_T and the (q^6 - 1)(q^2 + 1)-th power of every non-zero element -
	/// so every value the final exponentiation goes on to exponentiate. There, by Granger and Scott's
	/// formula,
	/// (a + b w + c w^2)^2 = (3a^2 - 2 conj(a)) + (3c^2 v + 2 conj(b)) w + (3b^2 - 2 conj(c)) w^2,
	/// where conj(x + y v) = x - y v is the q^2-power Frobenius of F_p4: three F_p4 squarings where
	/// <c>sqr</c> takes two F_p4 products and three squarings. For any other element - one of
	/// order dividing q^6 + 1, as f^(q^6 - 1) is, included - the result is not its square, so
	/// <c>sqr</c> stays the general squaring the Miller loop needs.
	/// </summary>
	internal virtual Fp12 CyclotomicSquare() {
		return CyclotomicSquare(new int[CYCLOTOMIC_SQR_SCRATCH]);
	}

	// cyclotomicSquare() on the scratch t, of CYCLOTOMIC_SQR_SCRATCH limbs - see multiply(Fp12, int[])
	internal virtual Fp12 CyclotomicSquare(int[] t) {
		int[] z = new int[SIZE];
		CyclotomicSqr(limbs, 0, null, 0, z, 0, t, 0);
		return new Fp12(z);
	}

	//    /**
	//     * The square of this element when it is m y, for y in the cyclotomic subgroup and m a non-zero
	//     * element of F_q, given as {@link Fp} holds one - the form in which {@link #powSecure} carries
	//     * its running values. It is m^2 y^2, and Granger and Scott's formula for y^2 gives it in the
	//     * coefficients a, b and c of m y as
	//     * (3a^2 - 2m conj(a)) + (3c^2 v + 2m conj(b)) w + (3b^2 - 2m conj(c)) w^2, conj being F_q-linear:
	//     * {@link #cyclotomicSquare()}'s three F_p4 squarings and twelve products by m. The formula
	//     * without the m would not give it, since m y is not in the subgroup.
	//     */
	//    Fp12 cyclotomicSquare(int[] m)
	//    {
	//        int[] z = new int[SIZE];
	//        cyclotomicSqr(limbs, 0, m, 0, z, 0, new int[CYCLOTOMIC_SQR_SCRATCH], 0);
	//        return new Fp12(z);
	//    }
	//    /**
	//     * This element times s, an element of F_q given as {@link Fp} holds one: each of its twelve
	//     * coefficients times s.
	//     */
	//    Fp12 scale(int[] s)
	//    {
	//        int[] z = new int[SIZE];
	//        for (int i = 0; i < SIZE; i += Fp.SIZE)
	//        {
	//            Fp.mul(limbs, i, s, 0, z, i);
	//        }
	//        return new Fp12(z);
	//    }
	/// <summary>The coefficient of w^i, i being 0, 1 or 2.</summary>
	internal virtual Fp4 Coefficient(int i) {
		return new Fp4(Arrays.CopyOfRange(limbs, i * Fp4.SIZE, (i + 1) * Fp4.SIZE));
	}

	internal virtual Fp12 Invert() {
		// cubic extension inverse, L = F_p4[w]/(w^3 - gamma), gamma = v:
		//   t0 = a^2 - gamma*b*c ; t1 = gamma*c^2 - a*b ; t2 = b^2 - a*c
		//   norm = a*t0 + gamma*(b*t2 + c*t1) ;  inv = (t0 + t1 w + t2 w^2)/norm
		Fp4 a = Coefficient(0);
		Fp4 b = Coefficient(1);
		Fp4 c = Coefficient(2);
		Fp4 t0 = a.Square().Subtract(b.Multiply(c).MulV());
		Fp4 t1 = c.Square().MulV().Subtract(a.Multiply(b));
		Fp4 t2 = b.Square().Subtract(a.Multiply(c));
		Fp4 norm = a.Multiply(t0).Add(b.Multiply(t2).Add(c.Multiply(t1)).MulV());
		Fp4 ni = norm.Invert();
		return new Fp12(t0.Multiply(ni), t1.Multiply(ni), t2.Multiply(ni));
	}

	/// <summary>
	/// Variable-time exponentiation, for PUBLIC exponents only; the pairing's final exponentiation
	/// does not call it, raising to the BN parameter t through a chain of its own. For secret
	/// exponents use <see cref="Fp12.PowSecure"/>. The base must lie in the cyclotomic subgroup, as G_T and
	/// every value the final exponentiation exponentiates do, since the squaring is
	/// <c>cyclotomicSquare</c>.
	/// </summary>
	public virtual Fp12 Pow(BigInteger e) {
		if (e.Signum() < 0) {
			// the loop reads e's bits and so took a negative exponent as its magnitude, returning
			// x^|e| where x^-|e| was asked for. No in-tree call site passes one; this is for the
			// exported method.
			throw new System.ArgumentException("exponent must be non-negative");
		}
		Fp12 r = ONE;
		Fp12 b = this;
		int[] t = new int[MUL_SCRATCH];
		int n = e.BitLength();
		for (int i = 0; i < n; ++i) {
			if (e.TestBit(i)) {
				r = r.Multiply(b, t);
			}
			b = b.CyclotomicSquare(t);
		}
		Arrays.Clear(t);
		return r;
	}

	/// <summary>
	/// Exponentiation by a SECRET exponent, a signing nonce or an ephemeral secret, as in w = g^r,
	/// of a base that can change from call to call - for SM9, the pairing value each key exchange
	/// forms with its peer's value and raises to its ephemeral. The exponent is split into four,
	/// whose bits are read together, a column at a time from the top: each column squares the
	/// running value once and multiplies in an entry of a table of sixteen, the same steps whatever
	/// the bits are, and each entry is read out of the table in full, so that neither the operations
	/// nor the memory they read depend on the exponent - eighty-one squarings and eighty-one
	/// products, and seven more products for the table, where windows of four bits over the exponent
	/// blinded into 320 bits would take 316 squarings and ninety-four products. Unlike <see cref="Fp12.Pow"/>,
	/// it does not leak the exponent's Hamming weight or individual bits. The exponent must satisfy
	/// 0 &lt;= e &lt; N (every SM9 secret exponent is reduced mod the group order N), and the
	/// base must lie in the order-N subgroup of G_T, which every value SM9 raises to a secret
	/// power does - each is an R-ate pairing result, and the final exponentiation puts it there.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The split is Galbraith and Scott's. Raising to q is a Frobenius map, a handful of products in
	/// F_q, and on the order-N subgroup it is raising to LAMBDA = q mod N = 6t^2, so g^e is the
	/// product of g^k0, (g^q)^k1, (g^(q^2))^k2 and (g^(q^3))^k3 for any four exponents with
	/// k0 + k1 LAMBDA + k2 LAMBDA^2 + k3 LAMBDA^3 = e mod N; <c>decompose</c> forms four below 2^82
	/// from e and a random draw. They are read in Faz-Hernandez, Longa and Sanchez's sign-aligned
	/// columns: k0 is odd and its digits are 1 or -1, the top one 1, and the digits of the other
	/// three are 0 or the digit of k0 in the same column - see <c>recode</c>. So entry v + 8s of the
	/// table, for v = v1 + 2v2 + 4v3 and s = 0 or 1, is (g g^(q v1) g^(q^2 v2) g^(q^3 v3))^(1 - 2s),
	/// and each column reads the entry its digits of k1, k2 and k3 pick out, with s = 1 where its
	/// digit of k0 is -1: the inverse of an element of the subgroup is its conjugate, so the last
	/// eight entries are the conjugates of the first eight. Every entry carries g or its inverse, so
	/// none is 1, an element all but one of whose twelve coefficients are 0.
	/// </para><para>
	/// A random multiple of N added to e, as the other secret exponentiations and multiplications
	/// blind their secret, would not change the four exponents - the split of e + rN is the split of
	/// e - so decompose blinds the split itself, with random multiples of four vectors that stand for
	/// 0 mod N: sixty-three random bits, as many as <c>SM9Curve.blind</c> draws for its multiple of N,
	/// and the columns differ from call to call whatever e is. They take the same steps whatever e is
	/// as well, from a top column whose digit of k0 is 1, so that no column spends its steps on the
	/// running value 1.
	/// </para><para>
	/// The blinding leaves each running value a power of the base fixed by the columns already taken,
	/// so anyone who knows the base could work out, column by column, the value each step is given.
	/// So the table's entries carry a random non-zero m in F_q drawn for the call - the Frobenius
	/// fixes m, so the conjugates carry it too - and the running value carries a factor f of F_q,
	/// starting at m: the square <c>cyclotomicSqr</c> forms of f y carries f^2, and a product with an
	/// entry carries f m, so f is updated with each step and divided out once at the end. Every value
	/// the exponentiation works on carries a factor no two calls share, as the Miller loop's values do.
	/// </para><para>
	/// Reading the table in full still leaves one step of each column's scan depending on the
	/// column's bits: the one that moves its entry into place, the only step that moves any words. So
	/// each column's scan starts at an entry drawn at random for it, one byte each of an
	/// eighty-two-byte draw the call makes, and wraps round, and the value it reads into is cleared
	/// first - see <c>lookup</c>.</para>
	/// </remarks>
	public virtual Fp12 PowSecure(BigInteger e) {
		if (e.Signum() < 0 || e.CompareTo(Sm9Curve.N) >= 0) {
			// the javadoc's 0 <= e < N was a precondition nothing enforced: a wider exponent was
			// silently truncated to the fixed width and a negative one read as its magnitude, and
			// the split below bounds the exponents it forms only for an e in range.
			throw new System.ArgumentException("exponent must be in the range [0, N)");
		}
		int[][] k = Decompose(e);
		int[] m = new int[Fp.SIZE];
		int[] table = null;
		try {
			Fp.RandomNonZero(CryptoServicesRegistrar.SecureRandom, m, 0);
			table = SplitTable(m);
			return SplitPower(table, m, k);
		}
		finally {
			// in a finally, as the draws after the split can throw, and the split stands for e
			for (int j = 0; j < k.Length; ++j) {
				Arrays.Clear(k[j]);
			}
			Arrays.Clear(m);
			Arrays.Clear(table);
		}
	}

	// the number of columns powSecure reads, the number of entries in its table, and the number of
	// 32-bit words each of the four exponents it splits the exponent into is formed on: k0 lies
	// below 2^SPLIT_COLUMNS and the other three below 2^(SPLIT_COLUMNS - 1) - see decompose
	private const int SPLIT_COLUMNS = 82;

	private const int SPLIT_ENTRIES = 16;

	private const int SPLIT_WORDS = 3;

	// the rows b0 = (2t + 1, 0, 2t, 1), b1 = (2t, t + 1, -t, t), b2 = (t + 1, t, t, -2t) and
	// b3 = (2t + 1, -t, -t - 1, -t) of a basis of the lattice of the (x0, x1, x2, x3) with
	// x0 + x1 LAMBDA + x2 LAMBDA^2 + x3 LAMBDA^3 = 0 mod N, LAMBDA = 6t^2, each coordinate x t + y
	// given as {x, y}; the basis's determinant is -N, the lattice's index in Z^4
	private static readonly int[][][] SPLIT_BASIS;

	// -b_i mod 2^96 for each row, coordinate by coordinate, and b0 itself, as SPLIT_WORDS words each
	private static readonly int[][][] SPLIT_NEGATED_ROWS;

	private static readonly int[][] SPLIT_ROW0;

	// round(2^320 a_i / N) as eight words, for a0 = 6t^3 + 6t^2 + 2t, a1 = 6t^3 - t, a2 = 2t + 1 and
	// a3 = 6t^3 + 6t^2 + t: (1, 0, 0, 0) = sum_i (a_i / N) b_i
	private static readonly int[][] SPLIT_ROUNDING;

	// the multiples of the rows the blinding's multiples start from, the smallest that keep every
	// coordinate non-negative whatever the exponent and the draw are - see decompose
	private static readonly int[] SPLIT_OFFSETS;

	private const long M = 0xFFFFFFFFL;

	/// <summary>
	/// Four exponents k0, k1, k2 and k3 with k0 + k1 LAMBDA + k2 LAMBDA^2 + k3 LAMBDA^3 = e mod N,
	/// for LAMBDA = q mod N, k0 odd and below 2^82 and the others non-negative and below 2^81, each
	/// as three 32-bit words, least significant first - those <see cref="Fp12.PowSecure"/> reads - formed from
	/// e, below N, and a random draw, in the same steps whatever e and the draw are.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The rows of SPLIT_BASIS stand for 0 mod N: b_i0 + b_i1 LAMBDA + b_i2 LAMBDA^2 + b_i3 LAMBDA^3
	/// = 0 mod N, and they form a basis of the lattice of all such vectors, whose entries are at most
	/// 2t + 1 in magnitude. (e, 0, 0, 0) is sum_i y_i b_i for y_i = e a_i / N, a_i as for
	/// SPLIT_ROUNDING, and, taking c_i as floor((e G_i + 2^319) / 2^320) for G_i = round(2^320 a_i / N),
	/// within 1/2 + 2^-65 of y_i, (e, 0, 0, 0) - sum_i c_i b_i stands for e and has coordinates no
	/// larger in magnitude than 1/2 + 2^-65 times the sum of the magnitudes in their column of the
	/// basis: 3.5t + 2, 1.5t + 1, 2.5t + 1 and 2t + 1 (Babai's rounding).
	/// </para><para>
	/// To that, (SPLIT_OFFSETS[i] + r_i) b_i is added for each row, for sixteen bits r_i drawn for
	/// the row, which leaves what the exponents stand for as it is, the rows standing for 0 mod N: the
	/// offsets make every coordinate non-negative, whatever e and r are, with k0 below 2^82 and the
	/// others below 2^81. The lowest bit of r_0 is not drawn but set where k0 would otherwise be even,
	/// b0's first coordinate being odd: sixty-three random bits in all, and the map from the r_i to the
	/// four exponents is one to one, the rows being independent. The coordinates are formed mod 2^96,
	/// three words, which holds them exactly, and c_i mod 2^96 is words 10 to 12 of e G_i + 2^319.</para>
	/// </remarks>
	private static int[][] Decompose(BigInteger e) {
		byte[] draw = new byte[8];
		CryptoServicesRegistrar.SecureRandom.NextBytes(draw);
		int[] x = ((int[])(object)Nat.FromBigInteger(256, e));
		int[] zz = new int[16];
		int[] d = new int[SPLIT_WORDS];
		int[] s = new int[SPLIT_WORDS];
		int[] p = new int[2 * SPLIT_WORDS];
		int[][] k = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(4, SPLIT_WORDS);
		JavaSystem.Arraycopy(x, 0, k[0], 0, SPLIT_WORDS);
		for (int i = 0; i < 4; ++i) {
			// d = c_i - (SPLIT_OFFSETS[i] + r_i), r_0 without its lowest bit
			Nat.Mul(8, (uint[])(object)(x), (uint[])(object)(SPLIT_ROUNDING[i]), (uint[])(object)(zz));
			long c = (zz[9] & M) + 0x80000000L;
			for (int w = 0; w < SPLIT_WORDS; ++w) {
				c = (c >>> 32) + (zz[10 + w] & M);
				d[w] = (int)c;
			}
			int r = ((draw[2 * i] & 0xFF) << 8) | (draw[2 * i + 1] & 0xFF);
			long o = SPLIT_OFFSETS[i] + (r & (i == 0 ? 0xFFFE : 0xFFFF));
			s[0] = (int)o;
			s[1] = (int)(o >> 32);
			s[2] = (int)(o >> 32);
			Nat.SubFrom(SPLIT_WORDS, (uint[])(object)(s), (uint[])(object)(d));
			// k -= d b_i
			for (int j = 0; j < 4; ++j) {
				Nat.Mul(SPLIT_WORDS, (uint[])(object)(d), 0, (uint[])(object)(SPLIT_NEGATED_ROWS[i][j]), 0, (uint[])(object)(p), 0);
				Nat.AddTo(SPLIT_WORDS, (uint[])(object)(p), (uint[])(object)(k[j]));
			}
		}
		// the lowest bit of r_0: b0 again where k0 is even
		int even = (k[0][0] & 1) ^ 1;
		for (int j = 0; j < 4; ++j) {
			Nat.CAddTo(SPLIT_WORDS, even, (uint[])(object)(SPLIT_ROW0[j]), (uint[])(object)(k[j]));
		}
		Arrays.Clear(draw);
		Arrays.Clear(x);
		Arrays.Clear(zz);
		Arrays.Clear(d);
		Arrays.Clear(s);
		Arrays.Clear(p);
		return k;
	}

	/// <summary>
	/// Rewrites the exponents <c>decompose</c> forms, in place, as the digits of their
	/// sign-aligned columns: k0 as S, whose bit c is set for each column c below the top one in which
	/// the digit of k0 is -1, and each other k_j as D_j = (k_j + S) xor S, whose bit c is set where
	/// the digit of k_j in column c is not 0, and so is the digit of k0.
	/// </summary>
	/// <remarks>
	/// The digit of k0 in the top column is 1, and in each column c below it 2 b_(c + 1) - 1, for bit
	/// b_(c + 1) of k0: the digits add up to k0 - b_0 + 1 = k0, k0 being odd, which is P - S for P the
	/// columns whose digit is 1. And for 0 &lt;= k_j &lt;= P, as every k_j below 2^81 is, P being at
	/// least 2^81, k_j + S lies below 2^82, D_j agrees with it on P and with its complement on S, and
	/// (D_j and P) - (D_j and S) = ((k_j + S) and P) - S + ((k_j + S) and S) = k_j.
	/// </remarks>
	private static void Recode(int[][] k) {
		int[] s = k[0];
		Nat.ShiftDownBit(SPLIT_WORDS, (uint[])(object)(s), unchecked((uint)(0)));
		for (int w = 0; w < SPLIT_WORDS; ++w) {
			s[w] = ~s[w];
		}
		s[SPLIT_WORDS - 1] &= (1 << (SPLIT_COLUMNS - 1 - 32 * (SPLIT_WORDS - 1))) - 1;
		for (int j = 1; j < 4; ++j) {
			Nat.AddTo(SPLIT_WORDS, (uint[])(object)(s), (uint[])(object)(k[j]));
			for (int w = 0; w < SPLIT_WORDS; ++w) {
				k[j][w] ^= s[w];
			}
		}
	}

	// column c of the digits recode leaves: the index of the table entry the column reads, v + 8s
	private static int SplitColumn(int[][] k, int c) {
		int w = c >>> 5;
		int b = c & 31;
		return (((k[0][w] >>> b) & 1) << 3) | (((k[3][w] >>> b) & 1) << 2) | (((k[2][w] >>> b) & 1) << 1) | ((k[1][w] >>> b) & 1);
	}

	/// <summary>
	/// The table <see cref="Fp12.PowSecure"/> reads: entry v + 8s, for v = v1 + 2v2 + 4v3 from 0 to 7 and s = 0
	/// or 1, is m (g g^(q v1) g^(q^2 v2) g^(q^3 v3))^(1 - 2s), g being this element.
	/// </summary>
	private int[] SplitTable(int[] m) {
		int[] table = new int[SPLIT_ENTRIES * SIZE];
		int[] t = new int[MUL_SCRATCH];
		Fp12 q2 = Sm9Pairing.Frobenius2(this);
		int[][] images = new int[][] { Sm9Pairing.Frobenius(this).limbs, q2.limbs, Sm9Pairing.Frobenius(q2).limbs };
		for (int i = 0; i < SIZE; i += Fp.SIZE) {
			Fp.Mul(limbs, i, m, 0, table, i);
		}
		for (int j = 0; j < images.Length; ++j) {
			// the entries from 2^j to 2^(j + 1) - 1 are those below 2^j times g^(q^(j + 1))
			for (int d = 0; d < 1 << j; ++d) {
				Mul(table, d * SIZE, images[j], 0, table, ((1 << j) + d) * SIZE, t, 0);
			}
		}
		for (int d = 0; d < SPLIT_ENTRIES / 2; ++d) {
			// entry d + 8 is entry d raised to q^6, which fixes m: F_p2 is fixed, v^(q^6) = -v and
			// w^(q^6) = -w, as SM9Pairing.frobenius6 has it
			int z = (d + SPLIT_ENTRIES / 2) * SIZE;
			JavaSystem.Arraycopy(table, d * SIZE, table, z, SIZE);
			Fp2.Neg(table, z + Fp2.SIZE, table, z + Fp2.SIZE);
			Fp2.Neg(table, z + 2 * Fp2.SIZE, table, z + 2 * Fp2.SIZE);
			Fp2.Neg(table, z + 5 * Fp2.SIZE, table, z + 5 * Fp2.SIZE);
		}
		for (int j = 0; j < images.Length; ++j) {
			Arrays.Clear(images[j]);
		}
		Arrays.Clear(t);
		return table;
	}

	/// <summary>
	/// g^(k0 + k1 q + k2 q^2 + k3 q^3), for g the element <c>splitTable</c> made the given table from
	/// with the given m and four exponents as <c>decompose</c> forms them, which it rewrites, by the
	/// sign-aligned columns <see cref="Fp12.PowSecure"/> describes.
	/// </summary>
	private static Fp12 SplitPower(int[] table, int[] m, int[][] k) {
		Recode(k);
		// the entry each column's lookup starts its scan at, a byte drawn for it
		byte[] starts = new byte[SPLIT_COLUMNS];
		CryptoServicesRegistrar.SecureRandom.NextBytes(starts);
		// the running value r = f y, from the top column, whose entry carries m
		int[] r = new int[SIZE];
		int[] x = new int[SIZE];
		int[] f = new int[Fp.SIZE];
		int[] t = new int[MUL_SCRATCH];
		int top = SPLIT_COLUMNS - 1;
		Lookup(table, SPLIT_ENTRIES, SplitColumn(k, top), (sbyte)starts[top], r);
		JavaSystem.Arraycopy(m, 0, f, 0, Fp.SIZE);
		for (int c = top - 1; c >= 0; --c) {
			CyclotomicSqr(r, 0, f, 0, r, 0, t, 0);
			Fp.Sqr(f, 0, f, 0);
			Lookup(table, SPLIT_ENTRIES, SplitColumn(k, c), (sbyte)starts[c], x);
			Mul(r, 0, x, 0, r, 0, t, 0);
			Fp.Mul(f, 0, m, 0, f, 0);
		}
		Fp.Inv(f, 0, f, 0);
		for (int i = 0; i < SIZE; i += Fp.SIZE) {
			Fp.Mul(r, i, f, 0, r, i);
		}
		Arrays.Clear(starts);
		Arrays.Clear(f);
		Arrays.Clear(x);
		Arrays.Clear(t);
		return new Fp12(r);
	}

	/// <summary>
	/// Exponentiation by a SECRET exponent, as <see cref="Fp12.PowSecure"/>, of a PUBLIC base that is raised to
	/// one exponent after another - for SM9, the pairing value a master public key fixes, which
	/// signing, encryption, encapsulation and the key exchange raise to their nonce or ephemeral: by
	/// Lim and Lee's comb, over two tables of thirty-two powers of this element each that the first
	/// call makes and this element keeps, 24 KB of values anyone who knows the base can compute. Each
	/// call takes thirty-one squarings and sixty-three products, where <see cref="Fp12.PowSecure"/>, which makes
	/// its table for the call, takes eighty-one squarings and eighty-eight products, seven of them for
	/// its table; the first also makes the tables, in 288 squarings and sixty-two products. The result
	/// is powSecure's, and so are the preconditions: 0 &lt;= e &lt; N, and the base must lie in
	/// the order-N subgroup of G_T.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The exponent is blinded with a random multiple of N into exactly 320 bits, as the secret
	/// multiplications in G1 and G2 blind their scalars - see <c>SM9Curve.blind</c> - and its bits
	/// fall into sixty-four columns of five, column c holding bits c, c + 64, c + 128, c + 192 and
	/// c + 256.
	/// Entry d of the first table, for d = d0 + 2d1 + 4d2 + 8d3 + 16d4, is this element g raised to
	/// 1 + d0 + d1 2^64 + d2 2^128 + d3 2^192 + d4 2^256, and entry d of the second is that raised to
	/// 2^32. The columns are read in pairs, c and c + 32, from the top pair down: each pair multiplies
	/// into the running value the entry column c's bits pick out of the first table and the one column
	/// c + 32's bits pick out of the second, the same steps whatever the bits are, and the running
	/// value is squared once between one pair and the next - thirty-one times, where a comb over the
	/// first table alone squares it between one column and the next, sixty-three times; and each entry
	/// is read out of its table in full, through <c>lookup</c>, so that neither the operations nor
	/// the memory they read depend on the exponent. The 1 in each entry's exponent makes entry 0 of
	/// the first table g rather than 1, an element all but one of whose twelve coefficients are 0,
	/// which a column whose bits are all 0 would otherwise multiply in, and entry 0 of the second
	/// g^(2^32). The product of the entries the columns read then carries g^(2^64 - 1) as well, so
	/// the comb is run over the blinded exponent less 2^64 - 1, which the blinding leaves positive.
	/// </para><para>
	/// As in <see cref="Fp12.PowSecure"/>, every call multiplies the tables' entries by a random non-zero m in
	/// F_q, drawn for it, before it reads any of them, and the running value carries a factor f of
	/// F_q that starts at m, is squared with each squaring and multiplied by m with each product,
	/// and is divided out at the end: every value the exponentiation works on carries a factor no
	/// two calls share. The copies of the tables the factor is applied to are erased when the call
	/// ends; the tables themselves hold only powers of the base. Two threads that make the first
	/// call together may both make the tables, and get equal tables.
	/// </para><para>
	/// And as in <see cref="Fp12.PowSecure"/>, each column's scan of its table starts at an entry drawn at
	/// random for it, one byte each of a sixty-four-byte draw the call makes, and wraps round, and the
	/// value it reads into is cleared first, so that the step of the scan that moves the column's
	/// entry into place does not give the column's bits away - see <c>lookup</c>.</para>
	/// </remarks>
	public virtual Fp12 PowSecureFixedBase(BigInteger e) {
		if (e.Signum() < 0 || e.CompareTo(Sm9Curve.N) >= 0) {
			throw new System.ArgumentException("exponent must be in the range [0, N)");
		}
		int[][] tables = CombTables();
		int[] k = Sm9Curve.Blind(e);
		try {
			Nat.SubFrom(k.Length, (uint[])(object)(Sm9Curve.COMB_OFFSET), (uint[])(object)(k));
			return CombPower(tables, k);
		}
		finally {
			// in a finally, as combPower's draws can throw, and the blinded exponent stands for e
			Arrays.Clear(k);
		}
	}

	// the number of tables powSecureFixedBase's comb reads, and the number of steps it takes: each reads
	// one column from each table, and each but the first squares the running value first
	private const int COMB_TABLES = 2;

	private const int COMB_STEPS = Sm9Curve.COMB_SPACING / COMB_TABLES;

	/// <summary>
	/// The tables <see cref="Fp12.PowSecureFixedBase"/> reads: the first holds the thirty-two elements
	/// g^(1 + d0 + d1 2^64 + d2 2^128 + d3 2^192 + d4 2^256) for d = d0 + 2d1 + 4d2 + 8d3 + 16d4 from
	/// 0 to 31, g being this element, and the second the first's raised to 2^32, made on the first
	/// call and kept.
	/// </summary>
	private int[][] CombTables() {
		int[][] tables = combTables;
		if (tables == null) {
			tables = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(COMB_TABLES, Sm9Curve.COMB_ENTRIES * SIZE);
			int[] b = Arrays.Clone(limbs);
			int[] t = new int[MUL_SCRATCH];
			for (int i = 0; i < Sm9Curve.COMB_TEETH; ++i) {
				for (int j = 0; j < COMB_TABLES; ++j) {
					if (i > 0 || j > 0) {
						// b = g^(2^(64 i + 32 j))
						for (int s = 0; s < COMB_STEPS; ++s) {
							CyclotomicSqr(b, 0, null, 0, b, 0, t, 0);
						}
					}
					if (i == 0) {
						// entry 0 of table j is g^(2^(32 j))
						JavaSystem.Arraycopy(b, 0, tables[j], 0, SIZE);
					}
					// the entries of table j from 2^i to 2^(i + 1) - 1 are those below 2^i times b
					for (int d = 0; d < 1 << i; ++d) {
						Mul(tables[j], d * SIZE, b, 0, tables[j], ((1 << i) + d) * SIZE, t, 0);
					}
				}
			}
			combTables = tables;
		}
		return tables;
	}

	/// <summary>
	/// g^(k + 2^64 - 1) for the base g of the given tables and k the 320 bits of ten 32-bit words,
	/// least significant first, by the comb <see cref="Fp12.PowSecureFixedBase"/> describes.
	/// </summary>
	private static Fp12 CombPower(int[][] tables, int[] k) {
		int[] m = new int[Fp.SIZE];
		Fp.RandomNonZero(CryptoServicesRegistrar.SecureRandom, m, 0);
		// the tables' entries times m, for this call
		int[][] tm = new int[tables.Length][];
		for (int j = 0; j < tm.Length; ++j) {
			tm[j] = new int[tables[j].Length];
			for (int i = 0; i < tm[j].Length; i += Fp.SIZE) {
				Fp.Mul(tables[j], i, m, 0, tm[j], i);
			}
		}
		// the entry each column's lookup starts its scan at, a byte drawn for it
		byte[] starts = new byte[Sm9Curve.COMB_SPACING];
		CryptoServicesRegistrar.SecureRandom.NextBytes(starts);
		// the running value r = f y, from the top pair of columns, whose entries carry m each: table
		// j is read over the columns from j COMB_STEPS on
		int[] r = new int[SIZE];
		int[] x = new int[SIZE];
		int[] f = new int[Fp.SIZE];
		int[] t = new int[MUL_SCRATCH];
		int top = COMB_STEPS - 1;
		Lookup(tm[0], Sm9Curve.COMB_ENTRIES, Sm9Curve.CombColumn(k, top), (sbyte)starts[top], r);
		JavaSystem.Arraycopy(m, 0, f, 0, Fp.SIZE);
		for (int j = 1; j < tm.Length; ++j) {
			int c = j * COMB_STEPS + top;
			Lookup(tm[j], Sm9Curve.COMB_ENTRIES, Sm9Curve.CombColumn(k, c), (sbyte)starts[c], x);
			Mul(r, 0, x, 0, r, 0, t, 0);
			Fp.Mul(f, 0, m, 0, f, 0);
		}
		for (int s = top - 1; s >= 0; --s) {
			CyclotomicSqr(r, 0, f, 0, r, 0, t, 0);
			Fp.Sqr(f, 0, f, 0);
			for (int j = 0; j < tm.Length; ++j) {
				int c = j * COMB_STEPS + s;
				Lookup(tm[j], Sm9Curve.COMB_ENTRIES, Sm9Curve.CombColumn(k, c), (sbyte)starts[c], x);
				Mul(r, 0, x, 0, r, 0, t, 0);
				Fp.Mul(f, 0, m, 0, f, 0);
			}
		}
		Fp.Inv(f, 0, f, 0);
		for (int i = 0; i < SIZE; i += Fp.SIZE) {
			Fp.Mul(r, i, f, 0, r, i);
		}
		Arrays.Clear(m);
		Arrays.Clear(starts);
		Arrays.Clear(f);
		for (int j = 0; j < tm.Length; ++j) {
			Arrays.Clear(tm[j]);
		}
		Arrays.Clear(x);
		Arrays.Clear(t);
		return new Fp12(r);
	}

	/// <summary>
	/// z = the entry at d of a table of the given number of elements, a power of 2, one after another,
	/// read by moving every entry into z under a mask that is set for the entry at d alone, so that
	/// which memory is read does not depend on d.
	/// </summary>
	/// <remarks>
	/// Of the steps of the scan, only the one that reaches the entry at d moves any words into z -
	/// none, if z already held that entry - so the step at which words move, and whether any do,
	/// would give d away to whoever can observe the moves. The scan therefore starts at the entry at
	/// start, taken mod the number of entries, and wraps round, reaching the entry at d at step
	/// (d - start) mod the number of entries, and z is cleared first: for a start drawn at random, the
	/// step that moves words is uniform whatever d is, and it moves the whole entry, whichever entry
	/// z held.
	/// </remarks>
	internal static void Lookup(int[] table, int entries, int d, int start, int[] z) {
		Nat.Zero(SIZE, (uint[])(object)(z));
		for (int j = 0; j < entries; ++j) {
			int i = (start + j) & (entries - 1);
			Nat.CMov(SIZE, ((i ^ d) - 1) >>> 31, (uint[])(object)(table), i * SIZE, (uint[])(object)(z), 0);
		}
	}

	/// <summary>
	/// z = x y, by Karatsuba's form in w with the reduction w^3 = v, w^4 = v w: six F_p4 products
	/// where the schoolbook form takes nine, formed as <c>Fp4.mulWide</c> forms them, and each of the
	/// twelve coefficients of the result formed from them unreduced and reduced once - twelve
	/// reductions for the fifty-four products in F_q. Every wide value lies between -30q^2 and 33q^2.
	/// z may be x or y.
	/// </summary>
	internal static void Mul(int[] x, int xOff, int[] y, int yOff, int[] z, int zOff, int[] t, int tOff) {
		int n = Fp4.SIZE;
		int w = Fp.WIDE;
		int v0 = tOff;
		int v1 = v0 + 4 * w;
		int v2 = v1 + 4 * w;
		int p1 = v2 + 4 * w;
		int p3 = p1 + 4 * w;
		int p2 = p3 + 4 * w;
		int sx = p2 + 4 * w;
		int sy = sx + n;
		int o = sy + n;
		int tt = o + w;
		Fp4.MulWide(x, xOff, y, yOff, t, v0, t, tt);
		// x0 y0
		Fp4.MulWide(x, xOff + n, y, yOff + n, t, v1, t, tt);
		// x1 y1
		Fp4.MulWide(x, xOff + 2 * n, y, yOff + 2 * n, t, v2, t, tt);
		// x2 y2
		Fp4.Add(x, xOff, x, xOff + n, t, sx);
		Fp4.Add(y, yOff, y, yOff + n, t, sy);
		Fp4.MulWide(t, sx, t, sy, t, p1, t, tt);
		// (x0 + x1)(y0 + y1)
		Fp4.Add(x, xOff + n, x, xOff + 2 * n, t, sx);
		Fp4.Add(y, yOff + n, y, yOff + 2 * n, t, sy);
		Fp4.MulWide(t, sx, t, sy, t, p3, t, tt);
		// (x1 + x2)(y1 + y2)
		Fp4.Add(x, xOff, x, xOff + 2 * n, t, sx);
		Fp4.Add(y, yOff, y, yOff + 2 * n, t, sy);
		Fp4.MulWide(t, sx, t, sy, t, p2, t, tt);
		// (x0 + x2)(y0 + y2)
		// for e in F_p4, e v = -2 e_3 + e_2 u + (e_0 + e_1 u) v, e_0 to e_3 its coefficients of 1, u,
		// v and u v
		// x0 y0 + (x1 y2 + x2 y1) v, with x1 y2 + x2 y1 = p3 - v1 - v2
		Fp.Combine(t, v0, 1, p3 + 3 * w, -2, v1 + 3 * w, 2, v2 + 3 * w, 2, t, o);
		Fp.ReduceWide(t, o, z, zOff);
		Fp.Combine(t, v0 + w, 1, p3 + 2 * w, 1, v1 + 2 * w, -1, v2 + 2 * w, -1, t, o);
		Fp.ReduceWide(t, o, z, zOff + Fp.SIZE);
		Fp.Combine(t, v0 + 2 * w, 1, p3, 1, v1, -1, v2, -1, t, o);
		Fp.ReduceWide(t, o, z, zOff + 2 * Fp.SIZE);
		Fp.Combine(t, v0 + 3 * w, 1, p3 + w, 1, v1 + w, -1, v2 + w, -1, t, o);
		Fp.ReduceWide(t, o, z, zOff + 3 * Fp.SIZE);
		// x0 y1 + x1 y0 + x2 y2 v, with x0 y1 + x1 y0 = p1 - v0 - v1
		Fp.Combine(t, p1, 1, v0, -1, v1, -1, v2 + 3 * w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + n);
		Fp.Combine(t, p1 + w, 1, v0 + w, -1, v1 + w, -1, v2 + 2 * w, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + Fp.SIZE);
		Fp.Combine(t, p1 + 2 * w, 1, v0 + 2 * w, -1, v1 + 2 * w, -1, v2, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + 2 * Fp.SIZE);
		Fp.Combine(t, p1 + 3 * w, 1, v0 + 3 * w, -1, v1 + 3 * w, -1, v2 + w, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + 3 * Fp.SIZE);
		// x0 y2 + x2 y0 + x1 y1 = p2 - v0 - v2 + v1
		for (int i = 0; i < 4; ++i) {
			Fp.Combine(t, p2 + i * w, 1, v0 + i * w, -1, v2 + i * w, -1, v1 + i * w, 1, t, o);
			Fp.ReduceWide(t, o, z, zOff + 2 * n + i * Fp.SIZE);
		}
	}

	/// <summary>
	/// z = x^2, by Chung and Hasan's SQR2: (a + b w + c w^2)^2 = (a^2 + 2bc v) + (2ab + c^2 v) w
	/// + (b^2 + 2ac) w^2, with b^2 + 2ac = (a - b + c)^2 - a^2 - c^2 + 2ab + 2bc: two F_p4 products and
	/// three squarings, formed as <c>Fp4.mulWide</c> and <c>Fp4.sqrWide</c> form them, and each
	/// coefficient of the result formed from them unreduced and reduced once. Every wide value lies
	/// between -30q^2 and 33q^2. z may be x.
	/// </summary>
	internal static void Sqr(int[] x, int xOff, int[] z, int zOff, int[] t, int tOff) {
		int n = Fp4.SIZE;
		int w = Fp.WIDE;
		int a2 = tOff;
		int ab = a2 + 4 * w;
		int s2 = ab + 4 * w;
		int bc = s2 + 4 * w;
		int c2 = bc + 4 * w;
		int s = c2 + 4 * w;
		int o = s + n;
		int tt = o + w;
		Fp4.SqrWide(x, xOff, t, a2, t, tt);
		// a^2
		Fp4.MulWide(x, xOff, x, xOff + n, t, ab, t, tt);
		// ab
		Fp4.Sub(x, xOff, x, xOff + n, t, s);
		Fp4.Add(t, s, x, xOff + 2 * n, t, s);
		Fp4.SqrWide(t, s, t, s2, t, tt);
		// (a - b + c)^2
		Fp4.MulWide(x, xOff + n, x, xOff + 2 * n, t, bc, t, tt);
		// bc
		Fp4.SqrWide(x, xOff + 2 * n, t, c2, t, tt);
		// c^2
		// for e in F_p4, e v = -2 e_3 + e_2 u + (e_0 + e_1 u) v
		// a^2 + 2bc v
		Fp.Combine(t, a2, 1, bc + 3 * w, -4, t, o);
		Fp.ReduceWide(t, o, z, zOff);
		Fp.Combine(t, a2 + w, 1, bc + 2 * w, 2, t, o);
		Fp.ReduceWide(t, o, z, zOff + Fp.SIZE);
		Fp.Combine(t, a2 + 2 * w, 1, bc, 2, t, o);
		Fp.ReduceWide(t, o, z, zOff + 2 * Fp.SIZE);
		Fp.Combine(t, a2 + 3 * w, 1, bc + w, 2, t, o);
		Fp.ReduceWide(t, o, z, zOff + 3 * Fp.SIZE);
		// 2ab + c^2 v
		Fp.Combine(t, ab, 2, c2 + 3 * w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + n);
		Fp.Combine(t, ab + w, 2, c2 + 2 * w, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + Fp.SIZE);
		Fp.Combine(t, ab + 2 * w, 2, c2, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + 2 * Fp.SIZE);
		Fp.Combine(t, ab + 3 * w, 2, c2 + w, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + 3 * Fp.SIZE);
		// (a - b + c)^2 - a^2 - c^2 + 2ab + 2bc
		for (int i = 0; i < 4; ++i) {
			Fp.Combine(t, s2 + i * w, 1, a2 + i * w, -1, c2 + i * w, -1, ab + i * w, 2, bc + i * w, 2, t, o);
			Fp.ReduceWide(t, o, z, zOff + 2 * n + i * Fp.SIZE);
		}
	}

	/// <summary>
	/// z = x^2 by Granger and Scott's formula, for x in the cyclotomic subgroup - see
	/// <c>cyclotomicSquare()</c> - or, when m is not null, for x = m y with y in that subgroup and
	/// m a non-zero element of F_q, the form in which <see cref="Fp12.PowSecure"/> carries its running values.
	/// x^2 is then m^2 y^2, and the formula for y^2 gives it in the coefficients a, b and c of m y as
	/// (3a^2 - 2m conj(a)) + (3c^2 v + 2m conj(b)) w + (3b^2 - 2m conj(c)) w^2, conj being F_q-linear:
	/// the same three F_p4 squarings and twelve products by m. The formula without the m would not
	/// give it, since m y is not in the subgroup. z may be x.
	/// </summary>
	/// <remarks>
	/// The squares are formed as <c>Fp4.sqrWide</c> forms them, and so are the products by m, or,
	/// where m is null, the coefficients of x themselves - see <c>Fp.toWide</c> - and each coefficient
	/// of the result is formed from them unreduced and reduced once. conj(x + y v) = x - y v adds or
	/// subtracts each coefficient of its argument, and c^2 v enters by the coefficients of c^2 that
	/// the product by v moves, so that no operand is the constant 0, as a negation's is. Every wide
	/// value lies between -21q^2 and 27q^2.
	/// </remarks>
	internal static void CyclotomicSqr(int[] x, int xOff, int[] m, int mOff, int[] z, int zOff, int[] t, int tOff) {
		int n = Fp4.SIZE;
		int w = Fp.WIDE;
		int a2 = tOff;
		int b2 = a2 + 4 * w;
		int c2 = b2 + 4 * w;
		int e = c2 + 4 * w;
		int o = e + 12 * w;
		int tt = o + w;
		Fp4.SqrWide(x, xOff, t, a2, t, tt);
		Fp4.SqrWide(x, xOff + n, t, b2, t, tt);
		Fp4.SqrWide(x, xOff + 2 * n, t, c2, t, tt);
		// m times each of the twelve coefficients of x, or where m is null each coefficient itself
		if (m == null) {
			for (int i = 0; i < 12; ++i) {
				Fp.ToWide(x, xOff + i * Fp.SIZE, t, e + i * w);
			}
		}
		else {
			for (int i = 0; i < 12; ++i) {
				Fp.MulWide(x, xOff + i * Fp.SIZE, m, mOff, t, e + i * w);
			}
		}
		int ma = e;
		int mb = e + 4 * w;
		int mc = e + 8 * w;
		// 3a^2 - 2m conj(a), conj(a) = a_0 + a_1 u - (a_2 + a_3 u) v
		Fp.Combine(t, a2, 3, ma, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff);
		Fp.Combine(t, a2 + w, 3, ma + w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + Fp.SIZE);
		Fp.Combine(t, a2 + 2 * w, 3, ma + 2 * w, 2, t, o);
		Fp.ReduceWide(t, o, z, zOff + 2 * Fp.SIZE);
		Fp.Combine(t, a2 + 3 * w, 3, ma + 3 * w, 2, t, o);
		Fp.ReduceWide(t, o, z, zOff + 3 * Fp.SIZE);
		// 3c^2 v + 2m conj(b), c^2 v = -2 e_3 + e_2 u + (e_0 + e_1 u) v for e = c^2
		Fp.Combine(t, c2 + 3 * w, -6, mb, 2, t, o);
		Fp.ReduceWide(t, o, z, zOff + n);
		Fp.Combine(t, c2 + 2 * w, 3, mb + w, 2, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + Fp.SIZE);
		Fp.Combine(t, c2, 3, mb + 2 * w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + 2 * Fp.SIZE);
		Fp.Combine(t, c2 + w, 3, mb + 3 * w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + 3 * Fp.SIZE);
		// 3b^2 - 2m conj(c)
		Fp.Combine(t, b2, 3, mc, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + 2 * n);
		Fp.Combine(t, b2 + w, 3, mc + w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + 2 * n + Fp.SIZE);
		Fp.Combine(t, b2 + 2 * w, 3, mc + 2 * w, 2, t, o);
		Fp.ReduceWide(t, o, z, zOff + 2 * n + 2 * Fp.SIZE);
		Fp.Combine(t, b2 + 3 * w, 3, mc + 3 * w, 2, t, o);
		Fp.ReduceWide(t, o, z, zOff + 2 * n + 3 * Fp.SIZE);
	}

	/// <summary>
	/// z = the compressed form of x^2, for x in the cyclotomic subgroup given by its compressed form c:
	/// written, as Karabina writes F_p12 = F_p4[w]/(w^3 - v) over F_p4 = F_p2[v]/(v^2 - u), as
	/// (g0 + g1 v) + (g2 + g3 v) w + (g4 + g5 v) w^2, x is fixed by g2, g3, g4 and g5, the last four
	/// F_p2 coefficients of its limbs - see <c>decompress</c> - and by Karabina's formulas
	/// h2 = 2(g2 + 3u B45), h3 = 3(A45 - (u + 1) B45) - 2g3, h4 = 3(A23 - (u + 1) B23) - 2g4 and
	/// h5 = 2(g5 + 3B23), for A_ij = (g_i + g_j)(g_i + u g_j) and B_ij = g_i g_j, x^2 is fixed by
	/// h2, h3, h4 and h5: four F_p2 products where <c>cyclotomicSqr</c> takes nine F_p2 squares.
	/// The products are formed as <c>Fp2.mulWide</c> forms them, and so are the g_i themselves - see
	/// <c>Fp.toWide</c> - and each coefficient of h2 to h5 is formed from them unreduced and reduced
	/// once: for B in F_p2, u B = -2 B_1 + B_0 u and (u + 1) B = (B_0 - 2 B_1) + (B_0 + B_1) u. Every
	/// wide value lies between -24q^2 and 27q^2. z may be c.
	/// </summary>
	internal static void CompressedSqr(int[] c, int cOff, int[] z, int zOff, int[] t, int tOff) {
		int n = Fp2.SIZE;
		int w = Fp.WIDE;
		int g2 = cOff;
		int g3 = cOff + n;
		int g4 = cOff + 2 * n;
		int g5 = cOff + 3 * n;
		int b45 = tOff;
		int b23 = b45 + 2 * w;
		int a45 = b23 + 2 * w;
		int a23 = a45 + 2 * w;
		int g = a23 + 2 * w;
		int s = g + 8 * w;
		int r = s + n;
		int o = r + n;
		int tt = o + w;
		Fp2.MulWide(c, g4, c, g5, t, b45, t, tt);
		// B45
		Fp2.MulWide(c, g2, c, g3, t, b23, t, tt);
		// B23
		Fp2.Add(c, g4, c, g5, t, s);
		Fp2.AddMulU(c, g4, c, g5, t, r);
		Fp2.MulWide(t, s, t, r, t, a45, t, tt);
		// A45
		Fp2.Add(c, g2, c, g3, t, s);
		Fp2.AddMulU(c, g2, c, g3, t, r);
		Fp2.MulWide(t, s, t, r, t, a23, t, tt);
		// A23
		// the eight coefficients of g2 to g5, in their order in c
		for (int i = 0; i < 8; ++i) {
			Fp.ToWide(c, cOff + i * Fp.SIZE, t, g + i * w);
		}
		// h2 = 2g2 + 6u B45
		Fp.Combine(t, g, 2, b45 + w, -12, t, o);
		Fp.ReduceWide(t, o, z, zOff);
		Fp.Combine(t, g + w, 2, b45, 6, t, o);
		Fp.ReduceWide(t, o, z, zOff + Fp.SIZE);
		// h3 = 3A45 - 3(u + 1) B45 - 2g3
		Fp.Combine(t, a45, 3, b45, -3, b45 + w, 6, g + 2 * w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + n);
		Fp.Combine(t, a45 + w, 3, b45, -3, b45 + w, -3, g + 3 * w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + Fp.SIZE);
		// h4 = 3A23 - 3(u + 1) B23 - 2g4
		Fp.Combine(t, a23, 3, b23, -3, b23 + w, 6, g + 4 * w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + 2 * n);
		Fp.Combine(t, a23 + w, 3, b23, -3, b23 + w, -3, g + 5 * w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + 2 * n + Fp.SIZE);
		// h5 = 2g5 + 6B23
		Fp.Combine(t, g + 6 * w, 2, b23, 6, t, o);
		Fp.ReduceWide(t, o, z, zOff + 3 * n);
		Fp.Combine(t, g + 7 * w, 2, b23 + w, 6, t, o);
		Fp.ReduceWide(t, o, z, zOff + 3 * n + Fp.SIZE);
	}

	/// <summary>
	/// The elements of the cyclotomic subgroup whose compressed forms - see <c>compressedSqr</c> -
	/// are the first count in c, one after another. Karabina gives each element's g1 as
	/// (u g5^2 + 3g4^2 - 2g3) / 4g2, or as 2g4 g5 / g3 where g2 is 0, and its g0 as
	/// u(2g1^2 + g2 g5 - 3g3 g4) + 1. Both quotients are formed and one is kept under a mask, and the
	/// denominators are inverted together - one inversion, and three F_p2 products for each other
	/// denominator (Montgomery's trick). None is 0: where g3 is 0 as well, the denominator is taken
	/// as 1, over a numerator of 0.
	/// </summary>
	/// <remarks>
	/// The squares and products in the numerators and in g0 are formed as <c>Fp2.sqrWide</c> and
	/// <c>Fp2.mulWide</c> form them, and so are g3 and 1 - see <c>Fp.toWide</c> - and each
	/// coefficient of the numerators, of 2g4 g5 and of g0 is formed from them unreduced and reduced
	/// once: for B in F_p2, u B = -2 B_1 + B_0 u. Every wide value lies between -22q^2 and 12q^2.
	/// </remarks>
	internal static Fp12[] Decompress(int[] c, int count) {
		int n = Fp2.SIZE;
		int w = Fp.WIDE;
		int[] num = new int[count * n];
		int[] den = new int[count * n];
		int[] pre = new int[count * n];
		// wide values: g4^2, g5^2, g3 and g4 g5 for the numerators, then g1^2, g2 g5 and g3 g4 for g0
		// over the first three; 1; and the sum reduced
		int s4 = 0;
		int s5 = s4 + 2 * w;
		int g3w = s5 + 2 * w;
		int b45 = g3w + 2 * w;
		int one = b45 + 2 * w;
		int o = one + w;
		int s1 = s4;
		int b25 = s5;
		int b34 = g3w;
		int a = o + w;
		int tt = a + n;
		int[] t = new int[tt + Fp2.MUL_SCRATCH];
		Fp.ToWide(Fp2.ONE.limbs, 0, t, one);
		for (int j = 0; j < count; ++j) {
			int g2 = j * COMPRESSED_SIZE;
			int g3 = g2 + n;
			int g4 = g2 + 2 * n;
			int g5 = g2 + 3 * n;
			int q = j * n;
			Fp2.SqrWide(c, g4, t, s4, t, tt);
			Fp2.SqrWide(c, g5, t, s5, t, tt);
			Fp.ToWide(c, g3, t, g3w);
			Fp.ToWide(c, g3 + Fp.SIZE, t, g3w + w);
			// u g5^2 + 3g4^2 - 2g3
			Fp.Combine(t, s5 + w, -2, s4, 3, g3w, -2, t, o);
			Fp.ReduceWide(t, o, num, q);
			Fp.Combine(t, s5, 1, s4 + w, 3, g3w + w, -2, t, o);
			Fp.ReduceWide(t, o, num, q + Fp.SIZE);
			Fp2.Add(c, g2, c, g2, t, a);
			Fp2.Add(t, a, t, a, den, q);
			// 4g2
			// 2g4 g5
			Fp2.MulWide(c, g4, c, g5, t, b45, t, tt);
			Fp.Combine(t, b45, 2, t, o);
			Fp.ReduceWide(t, o, t, a);
			Fp.Combine(t, b45 + w, 2, t, o);
			Fp.ReduceWide(t, o, t, a + Fp.SIZE);
			int g2Zero = Fp2.ZeroBit(c, g2);
			Nat.CMov(n, g2Zero, (uint[])(object)(t), a, (uint[])(object)(num), q);
			Nat.CMov(n, g2Zero, (uint[])(object)(c), g3, (uint[])(object)(den), q);
			Nat.CMov(n, g2Zero & Fp2.ZeroBit(c, g3), (uint[])(object)(Fp2.ONE.limbs), 0, (uint[])(object)(den), q);
		}
		JavaSystem.Arraycopy(den, 0, pre, 0, n);
		for (int j = 1; j < count; ++j) {
			Fp2.Mul(pre, (j - 1) * n, den, j * n, pre, j * n, t, tt);
		}
		int[] inv = new int[n];
		Fp2.Inv(pre, (count - 1) * n, inv, 0);
		for (int j = count - 1; j > 0; --j) {
			Fp2.Mul(inv, 0, pre, (j - 1) * n, t, a, t, tt);
			// the inverse of den_j
			Fp2.Mul(inv, 0, den, j * n, inv, 0, t, tt);
			// of den_0 ... den_(j-1)
			JavaSystem.Arraycopy(t, a, den, j * n, n);
		}
		JavaSystem.Arraycopy(inv, 0, den, 0, n);
		Fp12[] r = new Fp12[count];
		for (int j = 0; j < count; ++j) {
			int g2 = j * COMPRESSED_SIZE;
			int g3 = g2 + n;
			int g4 = g2 + 2 * n;
			int g5 = g2 + 3 * n;
			int[] z = new int[SIZE];
			JavaSystem.Arraycopy(c, g2, z, 2 * n, COMPRESSED_SIZE);
			Fp2.Mul(num, j * n, den, j * n, z, n, t, tt);
			// g1
			Fp2.SqrWide(z, n, t, s1, t, tt);
			Fp2.MulWide(c, g2, c, g5, t, b25, t, tt);
			Fp2.MulWide(c, g3, c, g4, t, b34, t, tt);
			// g0 = u B + 1 = (1 - 2 B_1) + B_0 u for B = 2g1^2 + g2 g5 - 3g3 g4
			Fp.Combine(t, s1 + w, -4, b25 + w, -2, b34 + w, 6, one, 1, t, o);
			Fp.ReduceWide(t, o, z, 0);
			Fp.Combine(t, s1, 2, b25, 1, b34, -3, t, o);
			Fp.ReduceWide(t, o, z, Fp.SIZE);
			r[j] = new Fp12(z);
		}
		Arrays.Clear(num);
		Arrays.Clear(den);
		Arrays.Clear(pre);
		Arrays.Clear(inv);
		Arrays.Clear(t);
		return r;
	}

	/// <summary>
	/// z = x (l0 + l2 w^2) for l0 in F_p4 and l2 in F_p2, the shape of the Miller loop's line
	/// values, which have neither a w term nor a v w^2 term:
	/// (a + b w + c w^2)(l0 + l2 w^2) = (a l0 + b l2 v) + (b l0 + c l2 v) w + (c l0 + a l2) w^2, with
	/// c l0 + a l2 = (a + c)(l0 + l2) - a l0 - c l2. It takes five F_p4 products - a l0, b l0, c l2,
	/// b l2 and (a + c)(l0 + l2) - of which the two by l2 cost two F_p2 products each rather than
	/// three: thirteen F_p2 products in all, where <c>mul</c> takes eighteen. They are formed as
	/// <c>Fp4.mulWide</c> and <c>Fp4.mulFp2Wide</c> form them, and each coefficient of the result
	/// is formed from them unreduced and reduced once. Every wide value lies between -10q^2 and
	/// 11q^2. z may be x.
	/// </summary>
	internal static void MulSparse(int[] x, int xOff, int[] l0, int l0Off, int[] l2, int l2Off, int[] z, int zOff, int[] t, int tOff) {
		int n = Fp4.SIZE;
		int w = Fp.WIDE;
		int al0 = tOff;
		int bl0 = al0 + 4 * w;
		int cl2 = bl0 + 4 * w;
		int bl2 = cl2 + 4 * w;
		int p = bl2 + 4 * w;
		int s = p + 4 * w;
		int l = s + n;
		int o = l + n;
		int tt = o + w;
		Fp4.MulWide(x, xOff, l0, l0Off, t, al0, t, tt);
		// a l0
		Fp4.MulWide(x, xOff + n, l0, l0Off, t, bl0, t, tt);
		// b l0
		Fp4.MulFp2Wide(x, xOff + 2 * n, l2, l2Off, t, cl2, t, tt);
		// c l2
		Fp4.MulFp2Wide(x, xOff + n, l2, l2Off, t, bl2, t, tt);
		// b l2
		Fp4.Add(x, xOff, x, xOff + 2 * n, t, s);
		// a + c
		Fp2.Add(l0, l0Off, l2, l2Off, t, l);
		// l0 + l2
		JavaSystem.Arraycopy(l0, l0Off + Fp2.SIZE, t, l + Fp2.SIZE, Fp2.SIZE);
		Fp4.MulWide(t, s, t, l, t, p, t, tt);
		// (a + c)(l0 + l2)
		// for e in F_p4, e v = -2 e_3 + e_2 u + (e_0 + e_1 u) v
		// a l0 + b l2 v
		Fp.Combine(t, al0, 1, bl2 + 3 * w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff);
		Fp.Combine(t, al0 + w, 1, bl2 + 2 * w, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + Fp.SIZE);
		Fp.Combine(t, al0 + 2 * w, 1, bl2, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + 2 * Fp.SIZE);
		Fp.Combine(t, al0 + 3 * w, 1, bl2 + w, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + 3 * Fp.SIZE);
		// b l0 + c l2 v
		Fp.Combine(t, bl0, 1, cl2 + 3 * w, -2, t, o);
		Fp.ReduceWide(t, o, z, zOff + n);
		Fp.Combine(t, bl0 + w, 1, cl2 + 2 * w, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + Fp.SIZE);
		Fp.Combine(t, bl0 + 2 * w, 1, cl2, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + 2 * Fp.SIZE);
		Fp.Combine(t, bl0 + 3 * w, 1, cl2 + w, 1, t, o);
		Fp.ReduceWide(t, o, z, zOff + n + 3 * Fp.SIZE);
		// (a + c)(l0 + l2) - a l0 - c l2
		for (int i = 0; i < 4; ++i) {
			Fp.Combine(t, p + i * w, 1, al0 + i * w, -1, cl2 + i * w, -1, t, o);
			Fp.ReduceWide(t, o, z, zOff + 2 * n + i * Fp.SIZE);
		}
	}

	public override bool Equals(object other) {
		if ((object)this == (object)other) {
			return true;
		}
		if (!(other is Fp12)) {
			return false;
		}
		return Fp2.IsEqual(limbs, ((Fp12)other).limbs);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(limbs);
	}

	static Fp12() {
		ONE = new Fp12(Fp4.ONE, Fp4.ZERO, Fp4.ZERO);
		SPLIT_BASIS = new int[][][] { new int[][] { new int[] { 2, 1 }, new int[] { 0, 0 }, new int[] { 2, 0 }, new int[] { 0, 1 } }, new int[][] { new int[] { 2, 0 }, new int[] { 1, 1 }, new int[] { -1, 0 }, new int[] { 1, 0 } }, new int[][] { new int[] { 1, 1 }, new int[] { 1, 0 }, new int[] { 1, 0 }, new int[] { -2, 0 } }, new int[][] { new int[] { 2, 1 }, new int[] { -1, 0 }, new int[] { -1, -1 }, new int[] { -1, 0 } } };
		SPLIT_NEGATED_ROWS = global::Org.BouncyCastle.Sharpen.Arrays.New<int[]>(4, 4);
		SPLIT_ROW0 = new int[4][];
		SPLIT_ROUNDING = new int[4][];
		{
			BigInteger t = Sm9Curve.T;
			BigInteger t2 = t.Multiply(t);
			BigInteger t3 = t2.Multiply(t);
			BigInteger two = BigInteger.ValueOf(2);
			BigInteger six = BigInteger.ValueOf(6);
			BigInteger mod = BigInteger.ONE.ShiftLeft(32 * SPLIT_WORDS);
			BigInteger[] a = new BigInteger[] { six.Multiply(t3.Add(t2)).Add(two.Multiply(t)), six.Multiply(t3).Subtract(t), two.Multiply(t).Add(BigInteger.ONE), six.Multiply(t3.Add(t2)).Add(t) };
			for (int i = 0; i < 4; ++i) {
				for (int j = 0; j < 4; ++j) {
					BigInteger b = t.Multiply(BigInteger.ValueOf(SPLIT_BASIS[i][j][0])).Add(BigInteger.ValueOf(SPLIT_BASIS[i][j][1]));
					SPLIT_NEGATED_ROWS[i][j] = ((int[])(object)Nat.FromBigInteger(32 * SPLIT_WORDS, b.Negate().Mod(mod)));
					if (i == 0) {
						SPLIT_ROW0[j] = ((int[])(object)Nat.FromBigInteger(32 * SPLIT_WORDS, b));
					}
				}
				SPLIT_ROUNDING[i] = ((int[])(object)Nat.FromBigInteger(256, a[i].ShiftLeft(320).Add(Sm9Curve.N.ShiftRight(1)).Divide(Sm9Curve.N)));
			}
		}
		SPLIT_OFFSETS = new int[] { 65536, 32771, -43688, -76461 };
	}
}
