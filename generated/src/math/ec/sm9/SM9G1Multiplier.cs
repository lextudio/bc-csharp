namespace Org.BouncyCastle.Math.EC.Sm9;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IPreCompCallback = Org.BouncyCastle.Math.EC.Multiplier.IPreCompCallback;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using IPreCompInfo = Org.BouncyCastle.Math.EC.Multiplier.IPreCompInfo;

/// <summary>
/// The multiplications of a point of G1 by a secret scalar that <see cref="Sm9Curve.MultiplySecure"/>
/// and <see cref="Sm9Curve.SumOfTwoMultipliesSecure"/> run: Lim and Lee's comb, for a point multiplied by
/// many - P1, which the KGC multiplies by its secrets, a signing key ds, which each signature multiplies
/// by its l, and an encryption master public key P_pub-e, which encryption, encapsulation and the key
/// exchange multiply by their ephemeral r, beside P1 by r h1, for the [r]Q = [r h1]P1 + [r]P_pub-e they
/// send - over a table of thirty-two multiples of the point and their doubles that the point keeps once
/// it is made, and run over two such tables at once for a sum of two multiples. It computes in F_q as
/// <see cref="Fp"/> holds it, in Jacobian coordinates, (X, Y, Z) standing for (X/Z^2, Y/Z^3), and:
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item><description>blinds the scalar with a random multiple of N, which leaves [k]P unchanged for a point of G1,
/// into a value of exactly 320 bits, the first of them set (see <c>SM9Curve.blind</c>), so that the
/// digits it reads are not the scalar's own and differ from call to call;</description></item>
/// <item><description>carries the entries it reads by a random non-zero lambda of F_q drawn for the call, from (x, y)
/// to (lambda^2 x, lambda^3 y), points of the curve y^2 = x^3 + 5 lambda^6, which that map takes G1's
/// curve to, and runs there - the doubling and the addition do not involve the curve's constant, and
/// a result (X, Y, Z) there is (X, Y, lambda Z) here - so that the coordinates of the entry a digit
/// picks, which the arithmetic takes as operands, differ from call to call;</description></item>
/// <item><description>reads each entry by moving every entry of the table into place under a mask set for the one
/// picked alone, starting from an entry drawn at random for the read and wrapping round, into a value
/// cleared first (see <c>lookup</c>), so that neither the memory read nor the step of the scan that
/// moves the entry gives the digit away;</description></item>
/// <item><description>takes the cases its addition's formulas do not - the running point at infinity, or equal to
/// the entry it adds - by the same steps as any other, wherever they can arise: it reads the entry's
/// double, which the table holds beside the entry, and the right one of the three is kept under masks
/// (see <c>addEntry</c>);</description></item>
/// <item><description>and brings the result to affine coordinates by one inversion, blinded by a random factor as
/// ECPoint.normalize() blinds one.</description></item>
/// </list>
/// It neither branches on the scalar's bits nor reads memory they choose. BouncyCastle's multipliers,
/// which it replaces, read the scalar's own digits, from entries that were the same for every call.
/// </remarks>
internal sealed partial class Sm9g1Multiplier {
	// the offsets of a Jacobian point's coordinates X, Y and Z, elements of F_q, in its limbs, the size
	// of a point, the size of an affine point x || y, the scratch space the arithmetic takes, and the
	// offset in it at which the addition's formulas leave the sum
	private const int X = 0;

	private const int Y = Fp.SIZE;

	private const int Z = 2 * Fp.SIZE;

	private const int POINT = 3 * Fp.SIZE;

	private const int AFFINE = 2 * Fp.SIZE;

	private const int SCRATCH = 5 * Fp.WIDE + 6 * Fp.SIZE;

	private const int SUM = 2 * Fp.WIDE + 7 * Fp.SIZE;

	// the size of an entry of the comb's table: a point and its double, each x || y in affine
	// coordinates
	private const int ENTRY = 2 * AFFINE;

	/// <summary>The name the comb's table is kept under with its point.</summary>
	internal const string PRECOMP_NAME = "bc_sm9_g1_comb";

	/// <summary>
	/// [k]p for a point of G1 multiplied by many, by the comb: the blinded scalar's bits fall into
	/// sixty-four columns of five, column c holding bits c, c + 64, c + 128, c + 192 and c + 256, and
	/// entry d of the table, for d = d0 + 2d1 + 4d2 + 8d3 + 16d4, is
	/// [1 + d0 + d1 2^64 + d2 2^128 + d3 2^192 + d4 2^256]p. From the top column down, each column
	/// doubles the running point and adds the entry its bits pick out. The 1 in each entry's multiple
	/// makes entry 0 p rather than the point at infinity, which has no affine coordinates to hold;
	/// the entries the columns add then carry [2^64 - 1]p as well, so the comb is run over the blinded
	/// scalar less 2^64 - 1, which the blinding leaves positive. The multiple the running point stands
	/// for exceeds N from the first column, since the top one takes bit 319, so any of its additions
	/// may meet the point at infinity, or the entry it adds - for a small k such as 1 or 2 the
	/// blinding makes one of them happen in about one call in thirty-two - and each is made by
	/// <c>addEntry</c>, which takes both: the table holds each entry's double beside it, which the
	/// addition takes where the running point is equal to the entry, as it takes the entry itself
	/// where the running point is at infinity. A call takes sixty-three doublings and sixty-three
	/// additions, and no other doubling, and the first call for a point also makes its table (see
	/// <c>combTable</c>).
	/// </summary>
	internal static ECPoint Comb(ECPoint p, BigInteger k) {
		ECCurve curve = p.Curve;
		if (p.IsInfinity || k.Signum() == 0) {
			return curve.Infinity;
		}
		int[] table = DoCombTable(p);
		int[] blinded = Sm9Curve.Blind(k);
		Nat.SubFrom(blinded.Length, (uint[])(object)(Sm9Curve.COMB_OFFSET), (uint[])(object)(blinded));
		ECPoint r = Comb(curve, table, blinded);
		Arrays.Clear(blinded);
		return r;
	}

	/// <summary>
	/// [a]p + [b]q for two points of G1 each multiplied by many, by the comb
	/// <c>comb(ECPoint, BigInteger)</c> describes, run over both their tables at once: each column
	/// doubles the running point once and adds the entry its bits pick out of p's table, over a's
	/// blinded value, and then the one they pick out of q's, over b's, so that the two multiplications
	/// share their sixty-three doublings and the inversion that brings the result to affine
	/// coordinates, where two combs would each take their own and the sum of their results a third
	/// inversion. Each scalar is blinded by its own multiple of N, and each table's entries are read
	/// by scans of their own, each from an entry drawn for it; both tables are carried by the one
	/// lambda drawn for the call, the curve it carries them to being the one their sum is formed on.
	/// Every addition is made by <c>addEntry</c>, which takes the running point at infinity, or
	/// equal to the entry it adds, whichever table the entry is read from - as for the comb, either
	/// can happen at any column, and after a column's first addition as well as its second. A call
	/// takes sixty-three doublings and 127 additions, and the first call for a point also makes its
	/// table. A point at infinity, or a scalar of 0, leaves the comb over the other point alone.
	/// </summary>
	internal static ECPoint Comb(ECPoint p, BigInteger a, ECPoint q, BigInteger b) {
		if (p.IsInfinity || a.Signum() == 0) {
			return Comb(q, b);
		}
		if (q.IsInfinity || b.Signum() == 0) {
			return Comb(p, a);
		}
		int[] tableP = DoCombTable(p);
		int[] tableQ = DoCombTable(q);
		int[] blindedA = Sm9Curve.Blind(a);
		int[] blindedB = Sm9Curve.Blind(b);
		Nat.SubFrom(blindedA.Length, (uint[])(object)(Sm9Curve.COMB_OFFSET), (uint[])(object)(blindedA));
		Nat.SubFrom(blindedB.Length, (uint[])(object)(Sm9Curve.COMB_OFFSET), (uint[])(object)(blindedB));
		ECPoint r = Comb(p.Curve, new int[][] { tableP, tableQ }, new int[][] { blindedA, blindedB });
		Arrays.Clear(blindedA);
		Arrays.Clear(blindedB);
		return r;
	}

	internal sealed class IPreCompCallback_1 : IPreCompCallback {
		internal IPreCompCallback_1(ECPoint val_p) {
			this.val_p = val_p;
		}

		public IPreCompInfo Precompute(IPreCompInfo existing) {
			if (existing is Sm9g1Multiplier.CombTable) {
				return existing;
			}
			return new Sm9g1Multiplier.CombTable(Sm9g1Multiplier.MakeCombTable(val_p));
		}

		internal readonly ECPoint val_p;
	}

	/// <summary>
	/// The table <c>comb</c> reads for p: the thirty-two points
	/// [1 + d0 + d1 2^64 + d2 2^128 + d3 2^192 + d4 2^256]p for d = d0 + 2d1 + 4d2 + 8d3 + 16d4 from 0
	/// to 31, each followed by its double, both as x || y in affine coordinates, 4 KB, made on the first
	/// call for p and kept with it, under <c>PRECOMP_NAME</c>, as BouncyCastle's comb keeps its own.
	/// p may be a private key, whose multiples the table then holds: the doublings and additions that
	/// make them run from a random representative of p, (x z^2, y z^3, z) for a z drawn for the
	/// purpose, rather than from p's own coordinates, each entry's double is formed from the entry as
	/// it is made - that of entry 0, [2]p, being entry 1 - and they are brought to affine coordinates by
	/// one inversion for each of the table's five sets of entries, of a product that carries z.
	/// </summary>
	private static int[] DoCombTable(ECPoint p) {
		Sm9g1Multiplier.CombTable kept = (Sm9g1Multiplier.CombTable)p.Curve.Precompute(p, PRECOMP_NAME, new IPreCompCallback_1(p));
		return kept.table;
	}

	private static int[] MakeCombTable(ECPoint p) {
		int[] table = new int[Sm9Curve.COMB_ENTRIES * ENTRY];
		int[] b = new int[POINT];
		int[] s = new int[Sm9Curve.COMB_ENTRIES * POINT];
		int[] u = new int[POINT];
		int[] d = new int[POINT];
		int[] t = new int[SCRATCH];
		AffineCoordinates(p, table, 0);
		RandomRepresentative(table, 0, b, t);
		for (int i = 0; i < Sm9Curve.COMB_TEETH; ++i) {
			if (i > 0) {
				// b = [2^(64 i)]p
				for (int j = 0; j < Sm9Curve.COMB_SPACING; ++j) {
					Twice(b, b, t);
				}
			}
			// the entries from 2^i to 2^(i + 1) - 1 are those below 2^i plus b - the first of them,
			// entry 1, the sum of p and itself - each followed by its double, as the table holds them
			for (int e = 0; e < 1 << i; ++e) {
				AddAffine(b, table, e * ENTRY, u, d, t);
				JavaSystem.Arraycopy(u, 0, s, 2 * e * POINT, POINT);
				Twice(u, u, t);
				JavaSystem.Arraycopy(u, 0, s, (2 * e + 1) * POINT, POINT);
			}
			Normalize(s, 2 << i, table, (1 << i) * ENTRY, t);
		}
		// entry 0's double, [2]p, is entry 1
		JavaSystem.Arraycopy(table, ENTRY, table, AFFINE, AFFINE);
		Arrays.Clear(b);
		Arrays.Clear(s);
		Arrays.Clear(u);
		Arrays.Clear(d);
		Arrays.Clear(t);
		return table;
	}

	// the table the comb reads for a point, kept with the point
	internal sealed partial class CombTable : IPreCompInfo {
		internal readonly int[] table;

		internal CombTable(int[] table) {
			this.table = table;
		}
	}

	/// <summary>
	/// [k + 2^64 - 1]p for p the point of the given table, and k the 320 bits of ten 32-bit words,
	/// least significant first, by the comb <c>comb(ECPoint, BigInteger)</c> describes, as a point
	/// of the given curve.
	/// </summary>
	private static ECPoint Comb(ECCurve curve, int[] table, int[] k) {
		return Comb(curve, new int[][] { table }, new int[][] { k });
	}

	/// <summary>
	/// The sum of [k_j + 2^64 - 1]p_j over the points p_j of the given tables, and k_j the 320 bits of
	/// ten 32-bit words each, least significant first, by the comb <c>comb(ECPoint, BigInteger)</c>
	/// describes run over every table at once - each column doubling the running point once and adding
	/// the entry its bits pick out of each table in turn - as a point of the given curve. Over one
	/// table it is that comb.
	/// </summary>
	private static ECPoint Comb(ECCurve curve, int[][] tables, int[][] ks) {
		int[] t = new int[SCRATCH];
		// the tables' points (x, y), the entries and their doubles, carried to (lambda^2 x, lambda^3 y),
		// for the lambda drawn here
		int[] l = new int[Fp.SIZE];
		int[] l2 = new int[Fp.SIZE];
		int[] l3 = new int[Fp.SIZE];
		Fp.RandomNonZero(CryptoServicesRegistrar.SecureRandom, l, 0);
		Fp.Sqr(l, 0, l2, 0);
		Fp.Mul(l2, 0, l, 0, l3, 0);
		int[][] tl = new int[tables.Length][];
		for (int j = 0; j < tables.Length; ++j) {
			tl[j] = new int[tables[j].Length];
			for (int i = 0; i < tl[j].Length; i += AFFINE) {
				Fp.Mul(tables[j], i + X, l2, 0, tl[j], i + X);
				Fp.Mul(tables[j], i + Y, l3, 0, tl[j], i + Y);
			}
		}
		// the entry each column's lookup in each table starts its scan at, a byte drawn for it: those
		// of table j from j COMB_SPACING on
		byte[] starts = new byte[tables.Length * Sm9Curve.COMB_SPACING];
		CryptoServicesRegistrar.SecureRandom.NextBytes(starts);
		// the running point r, from the top column's entry of the first table, to which those of the
		// others are added; e holds each entry read, with its double
		int[] r = new int[POINT];
		int[] e = new int[ENTRY];
		int top = Sm9Curve.COMB_SPACING - 1;
		Lookup(tl[0], Sm9Curve.COMB_ENTRIES, ENTRY, Sm9Curve.CombColumn(ks[0], top), (sbyte)starts[top], e);
		JavaSystem.Arraycopy(e, 0, r, X, AFFINE);
		JavaSystem.Arraycopy(Fp.ONE, 0, r, Z, Fp.SIZE);
		for (int j = 1; j < tables.Length; ++j) {
			Lookup(tl[j], Sm9Curve.COMB_ENTRIES, ENTRY, Sm9Curve.CombColumn(ks[j], top), (sbyte)starts[j * Sm9Curve.COMB_SPACING + top], e);
			AddEntry(r, e, r, t);
		}
		for (int c = top - 1; c >= 0; --c) {
			Twice(r, r, t);
			for (int j = 0; j < tables.Length; ++j) {
				Lookup(tl[j], Sm9Curve.COMB_ENTRIES, ENTRY, Sm9Curve.CombColumn(ks[j], c), (sbyte)starts[j * Sm9Curve.COMB_SPACING + c], e);
				AddEntry(r, e, r, t);
			}
		}
		// (X, Y, Z) on the curve the entries were carried to is (X, Y, lambda Z) on this one
		Fp.Mul(r, Z, l, 0, r, Z);
		ECPoint p = ToPoint(curve, r, t);
		Arrays.Clear(l);
		Arrays.Clear(l2);
		Arrays.Clear(l3);
		for (int j = 0; j < tl.Length; ++j) {
			Arrays.Clear(tl[j]);
		}
		Arrays.Clear(starts);
		Arrays.Clear(r);
		Arrays.Clear(e);
		Arrays.Clear(t);
		return p;
	}

	/// <summary>
	/// z = the entry at d of a table of the given number of entries, a power of 2, of the given number
	/// of words each, one after another - for the comb, a point and its double - read by moving every
	/// entry into z under a mask that is set for the entry at d alone, so that which memory is read
	/// does not depend on d, as
	/// <c>SM9G2Point.lookup</c> reads the entries of its table. As there, the scan starts at the entry
	/// at start, taken mod the number of entries, and wraps round, and z is cleared first: for a start
	/// drawn at random, the one step that moves words into z is uniform whatever d is, and it moves the
	/// whole entry.
	/// </summary>
	internal static void Lookup(int[] table, int entries, int size, int d, int start, int[] z) {
		Nat.Zero(size, (uint[])(object)(z));
		for (int s = 0; s < entries; ++s) {
			int i = (start + s) & (entries - 1);
			int pos = i * size;
			int mask = ((i ^ d) - 1) >> 31;
			for (int j = 0; j < size; ++j) {
				z[j] ^= (z[j] ^ table[pos + j]) & mask;
			}
		}
	}

	/// <summary>
	/// z = 2p for p = (X, Y, Z) in Jacobian coordinates on y^2 = x^3 + b for any b, which the formulas
	/// do not involve, the curve's a being 0: Z3 = 2YZ, so the point at infinity (Z = 0) doubles to
	/// itself with no case of its own; G1 has no point of order 2. z may be p.
	/// </summary>
	/// <remarks>
	/// X^2, Y^4, (X + Y^2)^2, (3X^2)^2 and 3X^2 (4XY^2 - X3) are formed in full, as <c>Fp.sqrWide</c>
	/// and <c>Fp.mulWide</c> form them, and 4XY^2, 3X^2, X3 and Y3 are formed from them unreduced and
	/// reduced once: six reductions where reducing each square and product took seven, and three
	/// additions and subtractions where it took fourteen. Every wide value lies between -8q^2 and 9q^2.
	/// </remarks>
	private static void Twice(int[] p, int[] z, int[] t) {
		int w = Fp.WIDE;
		int n = Fp.SIZE;
		int a = 0;
		int c = a + w;
		int s = c + w;
		int d = s + w;
		int b = d + w;
		int xb = b + n;
		int dd = xb + n;
		int e = dd + n;
		int y2 = e + n;
		int dx = y2 + n;
		int o = dx + n;
		Fp.SqrWide(p, X, t, a);
		// X^2
		Fp.Sqr(p, Y, t, b);
		// Y^2
		Fp.SqrWide(t, b, t, c);
		// Y^4
		Fp.Add(p, X, t, b, t, xb);
		Fp.SqrWide(t, xb, t, s);
		// (X + Y^2)^2
		Fp.Combine(t, s, 2, a, -2, c, -2, t, d);
		// 4XY^2
		Fp.ReduceWide(t, d, t, dd);
		Fp.Combine(t, a, 3, t, o);
		Fp.ReduceWide(t, o, t, e);
		// 3X^2
		Fp.Add(p, Y, p, Y, t, y2);
		Fp.Mul(t, y2, p, Z, z, Z);
		// Z3 = 2YZ
		Fp.SqrWide(t, e, t, s);
		// (3X^2)^2
		Fp.Combine(t, s, 1, d, -2, t, o);
		Fp.ReduceWide(t, o, z, X);
		// X3 = (3X^2)^2 - 8XY^2
		Fp.Sub(t, dd, z, X, t, dx);
		Fp.MulWide(t, e, t, dx, t, a);
		// 3X^2 (4XY^2 - X3)
		Fp.Combine(t, a, 1, c, -8, t, o);
		Fp.ReduceWide(t, o, z, Y);
		// Y3 = 3X^2 (4XY^2 - X3) - 8Y^4
	}

	/// <summary>
	/// z = p + a for p = (X1, Y1, Z1) in Jacobian coordinates and a = (x2, y2) in affine ones, from
	/// aOff, on y^2 = x^3 + b for any b, which neither formula involves: the additions that make the
	/// comb's table, whose point may be a private key, and whose first adds that point to entry 0, the
	/// point itself, to make entry 1. The formulas give (0, 0, 0) for the sum 2p of two equal points,
	/// and for p at infinity a point that is not the sum, a, where for p the negation of a they give
	/// the point at infinity, which is the sum, H being 0 and so Z3 = Z1 H = 0. So it forms 2p into d
	/// each time, and takes it, or a with Z = 1, in place of the sum under masks taken from H and the
	/// difference of the y-coordinates and from Z1, in the same steps whether either case arises or
	/// not, as SM9G2Point's addition for the table of its comb does; the comb's additions take the
	/// double from the table instead (see <c>addEntry</c>). z may be p; d may be neither.
	/// </summary>
	private static void AddAffine(int[] p, int[] a, int aOff, int[] z, int[] d, int[] t) {
		Twice(p, d, t);
		int equal = Sum(p, a, aOff, t);
		int pAtInfinity = ZeroBit(p, Z);
		Nat.CMov(POINT, equal, (uint[])(object)(d), 0, (uint[])(object)(t), SUM);
		Nat.CMov(AFFINE, pAtInfinity, (uint[])(object)(a), aOff, (uint[])(object)(t), SUM);
		Nat.CMov(Fp.SIZE, pAtInfinity, (uint[])(object)(Fp.ONE), 0, (uint[])(object)(t), SUM + Z);
		JavaSystem.Arraycopy(t, SUM, z, 0, POINT);
	}

	/// <summary>
	/// z = p + a for p = (X1, Y1, Z1) in Jacobian coordinates and an entry of the comb's table, e, the
	/// point a = (x2, y2) followed by its double 2a, both in affine coordinates: as <c>addAffine</c>
	/// adds, but with the double of a, where the running point is equal to a, read from the entry
	/// rather than formed from the running point beside the sum. It takes 2a, or a, with Z = 1 in
	/// place of the sum under the same masks, in the same steps whether either case arises or not, as
	/// SM9G2Point's addition for its comb does. z may be p.
	/// </summary>
	private static void AddEntry(int[] p, int[] e, int[] z, int[] t) {
		int equal = Sum(p, e, 0, t);
		int pAtInfinity = ZeroBit(p, Z);
		Nat.CMov(AFFINE, equal, (uint[])(object)(e), AFFINE, (uint[])(object)(t), SUM);
		Nat.CMov(AFFINE, pAtInfinity, (uint[])(object)(e), 0, (uint[])(object)(t), SUM);
		Nat.CMov(Fp.SIZE, equal | pAtInfinity, (uint[])(object)(Fp.ONE), 0, (uint[])(object)(t), SUM + Z);
		JavaSystem.Arraycopy(t, SUM, z, 0, POINT);
	}

	// the sum (X3, Y3, Z3) of p = (X1, Y1, Z1) in Jacobian coordinates and a = (x2, y2) in affine ones,
	// from aOff, by the formulas, into t from SUM; returns 1 if H and the difference of the
	// y-coordinates are both 0, as they are when p and a are the same point, and 0 if not. Y3 is
	// formed from its two products formed in full, unreduced, and reduced once, where each product was
	// reduced and their difference taken; every wide value lies between -q^2 and q^2
	private static int Sum(int[] p, int[] a, int aOff, int[] t) {
		int w = Fp.WIDE;
		int n = Fp.SIZE;
		int sv = 0;
		int yh = sv + w;
		int z1z1 = yh + w;
		int h = z1z1 + n;
		int s = h + n;
		int hh = s + n;
		int hhh = hh + n;
		int v = hhh + n;
		int dx = v + n;
		int o = SUM + POINT;
		Fp.Sqr(p, Z, t, z1z1);
		Fp.Mul(a, aOff + X, t, z1z1, t, h);
		Fp.Sub(t, h, p, X, t, h);
		// H = x2 Z1^2 - X1
		Fp.Mul(a, aOff + Y, p, Z, t, s);
		Fp.Mul(t, s, t, z1z1, t, s);
		Fp.Sub(t, s, p, Y, t, s);
		// y2 Z1^3 - Y1
		Fp.Sqr(t, h, t, hh);
		Fp.Mul(t, h, t, hh, t, hhh);
		Fp.Mul(p, X, t, hh, t, v);
		Fp.Sqr(t, s, t, SUM + X);
		Fp.Sub(t, SUM + X, t, hhh, t, SUM + X);
		Fp.Sub(t, SUM + X, t, v, t, SUM + X);
		Fp.Sub(t, SUM + X, t, v, t, SUM + X);
		// X3 = s^2 - H^3 - 2 X1 H^2
		Fp.Sub(t, v, t, SUM + X, t, dx);
		Fp.MulWide(t, s, t, dx, t, sv);
		Fp.MulWide(p, Y, t, hhh, t, yh);
		Fp.Combine(t, sv, 1, yh, -1, t, o);
		Fp.ReduceWide(t, o, t, SUM + Y);
		// Y3 = s (X1 H^2 - X3) - Y1 H^3
		Fp.Mul(p, Z, t, h, t, SUM + Z);
		// Z3 = Z1 H
		return ZeroBit(t, h) & ZeroBit(t, s);
	}

	// 1 if the element of F_q at xOff is 0, and 0 if not, all its limbs read
	private static int ZeroBit(int[] x, int xOff) {
		int d = 0;
		for (int i = 0; i < Fp.SIZE; ++i) {
			d |= x[xOff + i];
		}
		return 1 + ((d | -d) >> 31);
	}

	// the affine coordinates x || y of the n Jacobian points in p, none at infinity, into z from zOff,
	// by one inversion of the product of their Z coordinates, Montgomery's trick; the points are made
	// from a random representative, whose factor the product carries
	private static void Normalize(int[] p, int n, int[] z, int zOff, int[] t) {
		int[] c = new int[n * Fp.SIZE];
		JavaSystem.Arraycopy(p, Z, c, 0, Fp.SIZE);
		for (int i = 1; i < n; ++i) {
			Fp.Mul(c, (i - 1) * Fp.SIZE, p, i * POINT + Z, c, i * Fp.SIZE);
			// Z_0 Z_1 up to Z_i
		}
		int u = 0;
		int zi = Fp.SIZE;
		Fp.Inv(c, (n - 1) * Fp.SIZE, t, u);
		for (int i = n - 1; i > 0; --i) {
			Fp.Mul(t, u, c, (i - 1) * Fp.SIZE, t, zi);
			// Z_i^-1
			Fp.Mul(t, u, p, i * POINT + Z, t, u);
			// (Z_0 Z_1 up to Z_(i-1))^-1
			Affine(p, i * POINT, t, zi, z, zOff + i * AFFINE);
		}
		Affine(p, 0, t, u, z, zOff);
		Arrays.Clear(c);
	}

	// x || y = (X Z^-2, Y Z^-3) into z from zOff for the Jacobian point at pOff in p and Z^-1 at ziOff in
	// t, whose limbs from 2 Fp.SIZE to 4 Fp.SIZE it takes as scratch
	private static void Affine(int[] p, int pOff, int[] t, int ziOff, int[] z, int zOff) {
		int zi2 = 2 * Fp.SIZE;
		int zi3 = 3 * Fp.SIZE;
		Fp.Sqr(t, ziOff, t, zi2);
		Fp.Mul(t, zi2, t, ziOff, t, zi3);
		Fp.Mul(p, pOff + X, t, zi2, z, zOff + X);
		Fp.Mul(p, pOff + Y, t, zi3, z, zOff + Y);
	}

	// p's affine coordinates x || y, as elements of F_q given as Fp holds one, into z from zOff, for p
	// not at infinity; read through the field's encoding, as the point's own encoding reads them, and
	// Fp.decode, rather than through Fp.fromBigInteger, which is for public values
	private static void AffineCoordinates(ECPoint p, int[] z, int zOff) {
		ECPoint a = p.Normalize();
		byte[] b = new byte[32];
		a.AffineXCoord.EncodeTo(b, 0);
		Fp.Decode(b, 0, z, zOff + X);
		a.AffineYCoord.EncodeTo(b, 0);
		Fp.Decode(b, 0, z, zOff + Y);
		Arrays.Clear(b);
	}

	// (x z^2, y z^3, z) into p for the affine point x || y at aOff in a and a random non-zero z of F_q
	// drawn for the call
	private static void RandomRepresentative(int[] a, int aOff, int[] p, int[] t) {
		int zz = 0;
		Fp.RandomNonZero(CryptoServicesRegistrar.SecureRandom, p, Z);
		Fp.Sqr(p, Z, t, zz);
		Fp.Mul(a, aOff + X, t, zz, p, X);
		Fp.Mul(t, zz, p, Z, t, zz);
		Fp.Mul(a, aOff + Y, t, zz, p, Y);
	}

	// the point of the given curve that the Jacobian point p stands for: its Z is inverted once,
	// blinded by a random non-zero factor b as ECPoint.normalize() blinds it, as (Z b)^-1 b, and its
	// coordinates are handed over through their encoding; the point at infinity if Z is 0
	private static ECPoint ToPoint(ECCurve curve, int[] p, int[] t) {
		if (ZeroBit(p, Z) != 0) {
			return curve.Infinity;
		}
		int b = 0;
		int zi = Fp.SIZE;
		int w = 4 * Fp.SIZE;
		Fp.RandomNonZero(CryptoServicesRegistrar.SecureRandom, t, b);
		Fp.Mul(p, Z, t, b, t, zi);
		Fp.Inv(t, zi, t, zi);
		Fp.Mul(t, zi, t, b, t, zi);
		// Z^-1
		Affine(p, 0, t, zi, t, w);
		byte[] enc = new byte[64];
		Fp.Encode(t, w + X, enc, 0);
		Fp.Encode(t, w + Y, enc, 32);
		ECPoint r = curve.CreatePoint(new BigInteger(1, Arrays.CopyOfRange(enc, 0, 32)), new BigInteger(1, Arrays.CopyOfRange(enc, 32, 64)));
		Arrays.Clear(enc);
		return r;
	}

	private Sm9g1Multiplier() {
	}
}
