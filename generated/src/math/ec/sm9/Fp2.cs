namespace Org.BouncyCastle.Math.EC.Sm9;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Element of F_p2 = F_p[u]/(u^2 + 2), i.e. u^2 = -2, for the SM9 256-bit BN curve
/// (GM/T 0044.5-2016). Written a + b*u with a the low (constant) and b the high
/// (u-coefficient) dimension. Immutable: its sixteen limbs, a's and then b's, each in the form
/// <see cref="Fp"/> computes on, are not changed once it is made.
/// </summary>
/// <remarks>
/// The static methods compute on elements held in int arrays, as <see cref="Fp"/>'s do, for <see cref="Fp4"/>
/// and <see cref="Fp12"/>: an element is sixteen limbs from an offset, and a method that needs room for
/// intermediate values takes it as a scratch array and offset, of <c>MUL_SCRATCH</c> limbs for
/// the product and <c>SQR_SCRATCH</c> for the square. A result may be written over the operands
/// unless the method says otherwise. <c>mulWide</c> and <c>sqrWide</c> give the product and the
/// square as two wide values - see <c>Fp.WIDE</c> - for the products and squares over this field
/// to add into the coefficients of theirs before they reduce them.
/// </remarks>
internal partial class Fp2 {
	internal const int SIZE = 2 * Fp.SIZE;

	internal const int MUL_WIDE_SCRATCH = 2 * Fp.SIZE + 3 * Fp.WIDE;

	internal const int SQR_WIDE_SCRATCH = 3 * Fp.WIDE;

	internal const int MUL_SCRATCH = 2 * Fp.WIDE + MUL_WIDE_SCRATCH;

	internal const int SQR_SCRATCH = 2 * Fp.WIDE + SQR_WIDE_SCRATCH;

	private const long M = 0xFFFFFFFFL;

	internal static readonly Fp2 ZERO = new Fp2(new int[SIZE]);

	internal static readonly Fp2 ONE = new Fp2(BigInteger.ONE, BigInteger.ZERO);

	internal readonly int[] limbs;

	/// <summary>The element a + b u, for public values a and b, which are reduced mod q.</summary>
	internal Fp2(BigInteger a, BigInteger b) {
		limbs = new int[SIZE];
		Fp.FromBigInteger(a, limbs, 0);
		Fp.FromBigInteger(b, limbs, Fp.SIZE);
	}

	internal Fp2(int[] limbs) {
		this.limbs = limbs;
	}

	/// <summary>
	/// A random element of F_p2 other than zero, for the random representatives the pairing and
	/// the G2 scalar multiplication start from: its constant term is drawn from [1, q - 1] and its
	/// u-coefficient from [0, q - 1].
	/// </summary>
	internal static Fp2 RandomNonZero() {
		SecureRandom random = CryptoServicesRegistrar.SecureRandom;
		int[] z = new int[SIZE];
		Fp.RandomNonZero(random, z, 0);
		Fp.Random(random, z, Fp.SIZE);
		return new Fp2(z);
	}

	internal virtual bool IsZero() {
		return Fp.IsZero(limbs, 0) & Fp.IsZero(limbs, Fp.SIZE);
	}

	internal virtual Fp2 Add(Fp2 o) {
		int[] z = new int[SIZE];
		Add(limbs, 0, o.limbs, 0, z, 0);
		return new Fp2(z);
	}

	internal virtual Fp2 Subtract(Fp2 o) {
		int[] z = new int[SIZE];
		Sub(limbs, 0, o.limbs, 0, z, 0);
		return new Fp2(z);
	}

	internal virtual Fp2 Negate() {
		int[] z = new int[SIZE];
		Neg(limbs, 0, z, 0);
		return new Fp2(z);
	}

	internal virtual Fp2 Multiply(Fp2 o) {
		int[] z = new int[SIZE];
		Mul(limbs, 0, o.limbs, 0, z, 0, new int[MUL_SCRATCH], 0);
		return new Fp2(z);
	}

	internal virtual Fp2 Square() {
		int[] z = new int[SIZE];
		Sqr(limbs, 0, z, 0, new int[SQR_SCRATCH], 0);
		return new Fp2(z);
	}

	/// <summary>Multiply by u (u^2 = -2): (a + b u) * u = -2b + a u.</summary>
	internal virtual Fp2 MulU() {
		int[] z = new int[SIZE];
		AddMulU(ZERO.limbs, 0, limbs, 0, z, 0);
		return new Fp2(z);
	}

	/// <summary>The conjugate a - b u, which is this element's q-th power: u^q = u (u^2)^((q - 1)/2) = -u.</summary>
	internal virtual Fp2 Conjugate() {
		int[] z = new int[SIZE];
		Conj(limbs, 0, z, 0);
		return new Fp2(z);
	}

	internal virtual Fp2 Invert() {
		int[] z = new int[SIZE];
		if (!Inv(limbs, 0, z, 0)) {
			// only zero has norm zero, u^2 + 2 being irreducible, and the F_p4 and F_p12 inverses
			// each reduce to one of these - so this is where the tower says zero has no inverse,
			// in the G1 field's words
			throw new System.ArithmeticException("Inverse does not exist.");
		}
		return new Fp2(z);
	}

	internal static void Add(int[] x, int xOff, int[] y, int yOff, int[] z, int zOff) {
		Fp.Add(x, xOff, y, yOff, z, zOff);
		Fp.Add(x, xOff + Fp.SIZE, y, yOff + Fp.SIZE, z, zOff + Fp.SIZE);
	}

	internal static void Sub(int[] x, int xOff, int[] y, int yOff, int[] z, int zOff) {
		Fp.Sub(x, xOff, y, yOff, z, zOff);
		Fp.Sub(x, xOff + Fp.SIZE, y, yOff + Fp.SIZE, z, zOff + Fp.SIZE);
	}

	internal static void Neg(int[] x, int xOff, int[] z, int zOff) {
		Fp.Neg(x, xOff, z, zOff);
		Fp.Neg(x, xOff + Fp.SIZE, z, zOff + Fp.SIZE);
	}

	internal static void Conj(int[] x, int xOff, int[] z, int zOff) {
		JavaSystem.Arraycopy(x, xOff, z, zOff, Fp.SIZE);
		Fp.Neg(x, xOff + Fp.SIZE, z, zOff + Fp.SIZE);
	}

	/// <summary>z = x + y u = (x.a - 2 y.b) + (x.b + y.a) u, u^2 being -2. z may be x but not y.</summary>
	internal static void AddMulU(int[] x, int xOff, int[] y, int yOff, int[] z, int zOff) {
		Fp.Sub(x, xOff, y, yOff + Fp.SIZE, z, zOff);
		Fp.Sub(z, zOff, y, yOff + Fp.SIZE, z, zOff);
		Fp.Add(x, xOff + Fp.SIZE, y, yOff, z, zOff + Fp.SIZE);
	}

	/// <summary>
	/// z = x y: the two coefficients <c>mulWide</c> forms, each reduced once, where reducing its
	/// three products in F_q would take three reductions.
	/// </summary>
	internal static void Mul(int[] x, int xOff, int[] y, int yOff, int[] z, int zOff, int[] t, int tOff) {
		MulWide(x, xOff, y, yOff, t, tOff, t, tOff + 2 * Fp.WIDE);
		Fp.ReduceWide(t, tOff, z, zOff);
		Fp.ReduceWide(t, tOff + Fp.WIDE, z, zOff + Fp.SIZE);
	}

	/// <summary>z = x^2: the two coefficients <c>sqrWide</c> forms, each reduced once.</summary>
	internal static void Sqr(int[] x, int xOff, int[] z, int zOff, int[] t, int tOff) {
		SqrWide(x, xOff, t, tOff, t, tOff + 2 * Fp.WIDE);
		Fp.ReduceWide(t, tOff, z, zOff);
		Fp.ReduceWide(t, tOff + Fp.WIDE, z, zOff + Fp.SIZE);
	}

	/// <summary>
	/// zz = x y as two wide values, its constant term and then its u coefficient, by Karatsuba's form:
	/// (a + b u)(c + d u) = (ac - 2bd) + ((a + b)(c + d) - ac - bd) u, three products in F_q formed in
	/// full, with a + b and c + d reduced. Each coefficient lies between -2q^2 and q^2. t is scratch of
	/// <c>MUL_WIDE_SCRATCH</c> limbs, which zz may not overlap.
	/// </summary>
	internal static void MulWide(int[] x, int xOff, int[] y, int yOff, int[] zz, int zzOff, int[] t, int tOff) {
		int r = tOff + Fp.SIZE;
		int ac = tOff + 2 * Fp.SIZE;
		int bd = ac + Fp.WIDE;
		int p = bd + Fp.WIDE;
		Fp.Add(x, xOff, x, xOff + Fp.SIZE, t, tOff);
		Fp.Add(y, yOff, y, yOff + Fp.SIZE, t, r);
		Fp.MulWide(x, xOff, y, yOff, t, ac);
		Fp.MulWide(x, xOff + Fp.SIZE, y, yOff + Fp.SIZE, t, bd);
		Fp.MulWide(t, tOff, t, r, t, p);
		// ac - 2bd and p - ac - bd, together, a limb at a time, as Fp.combine forms each: the products
		// are below q^2, and so their top limbs 0
		long c0 = 0;
		long c1 = 0;
		for (int i = 0; i < 2 * Fp.SIZE; ++i) {
			long a = t[ac + i] & M;
			long b = t[bd + i] & M;
			c0 += a - (b << 1);
			zz[zzOff + i] = (int)c0;
			c0 >>= 32;
			c1 += (t[p + i] & M) - a - b;
			zz[zzOff + Fp.WIDE + i] = (int)c1;
			c1 >>= 32;
		}
		zz[zzOff + 2 * Fp.SIZE] = (int)c0;
		zz[zzOff + Fp.WIDE + 2 * Fp.SIZE] = (int)c1;
	}

	/// <summary>
	/// zz = x^2 as two wide values: (a + b u)^2 = (a^2 - 2b^2) + 2ab u, two squares and a product in
	/// F_q formed in full, a square taking thirty-six products of limbs where a product takes
	/// sixty-four. The constant term lies between -2q^2 and q^2 and the u coefficient between 0 and
	/// 2q^2. t is scratch of <c>SQR_WIDE_SCRATCH</c> limbs, which zz may not overlap.
	/// </summary>
	internal static void SqrWide(int[] x, int xOff, int[] zz, int zzOff, int[] t, int tOff) {
		int b2 = tOff + Fp.WIDE;
		int ab = b2 + Fp.WIDE;
		Fp.SqrWide(x, xOff, t, tOff);
		Fp.SqrWide(x, xOff + Fp.SIZE, t, b2);
		Fp.MulWide(x, xOff, x, xOff + Fp.SIZE, t, ab);
		// a^2 - 2b^2 and 2ab, together, as mulWide forms its two
		long c0 = 0;
		long c1 = 0;
		for (int i = 0; i < 2 * Fp.SIZE; ++i) {
			c0 += (t[tOff + i] & M) - ((t[b2 + i] & M) << 1);
			zz[zzOff + i] = (int)c0;
			c0 >>= 32;
			c1 += (t[ab + i] & M) << 1;
			zz[zzOff + Fp.WIDE + i] = (int)c1;
			c1 >>= 32;
		}
		zz[zzOff + 2 * Fp.SIZE] = (int)c0;
		zz[zzOff + Fp.WIDE + 2 * Fp.SIZE] = (int)c1;
	}

	/// <summary>z = x s, for s an element of F_q, which z may not be written over.</summary>
	internal static void MulFp(int[] x, int xOff, int[] s, int sOff, int[] z, int zOff) {
		Fp.Mul(x, xOff, s, sOff, z, zOff);
		Fp.Mul(x, xOff + Fp.SIZE, s, sOff, z, zOff + Fp.SIZE);
	}

	/// <summary>
	/// z = x^-1, or false for x = 0: (a + b u)^-1 = (a - b u) / (a^2 + 2b^2). The norm is inverted
	/// as (norm s)^-1 s for a random non-zero s, so the inversion runs on a value that tells nothing
	/// about the norm - the countermeasure <see cref="ECPoint.Normalize"/>
	/// applies, for the side channel Drucker and Gueron identified, although the inversion itself now
	/// runs in constant time. The KGC's G2 scalar multiplications, which run on its secrets - [ks]P2
	/// for a signature master key and [t2]P2 for each encryption user key it derives - reach it once,
	/// to bring their Jacobian result back to affine coordinates; so do the affine addition and
	/// doubling of G2 points, and the pairing's final exponentiation, through the F_p4 and F_p12
	/// inverses. (The Miller loop works in projective coordinates and inverts nothing.)
	/// </summary>
	internal static bool Inv(int[] x, int xOff, int[] z, int zOff) {
		int norm = 0;
		int factor = Fp.SIZE;
		int[] t = new int[2 * Fp.SIZE];
		Fp.Sqr(x, xOff, t, norm);
		Fp.Sqr(x, xOff + Fp.SIZE, t, factor);
		// b^2, until the factor is drawn
		Fp.Add(t, norm, t, factor, t, norm);
		Fp.Add(t, norm, t, factor, t, norm);
		// a^2 + 2b^2
		if (Fp.IsZero(t, norm)) {
			return false;
		}
		Fp.RandomNonZero(CryptoServicesRegistrar.SecureRandom, t, factor);
		Fp.Mul(t, norm, t, factor, t, norm);
		Fp.Inv(t, norm, t, norm);
		Fp.Mul(t, norm, t, factor, t, norm);
		// (a^2 + 2b^2)^-1
		MulFp(x, xOff, t, norm, z, zOff);
		Fp.Neg(z, zOff + Fp.SIZE, z, zOff + Fp.SIZE);
		Arrays.Clear(t);
		return true;
	}

	/// <summary>1 if the element at xOff is 0 and 0 if not, all its limbs read, for a mask.</summary>
	internal static int ZeroBit(int[] x, int xOff) {
		int d = 0;
		for (int i = 0; i < SIZE; ++i) {
			d |= x[xOff + i];
		}
		return 1 + ((d | -d) >> 31);
	}

	public override bool Equals(object other) {
		if ((object)this == (object)other) {
			return true;
		}
		if (!(other is Fp2)) {
			return false;
		}
		return IsEqual(limbs, ((Fp2)other).limbs);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(limbs);
	}

	// whether x and y hold the same limbs, which for the reduced form here is whether they are the
	// same element; compared in full, so the time taken does not say where they differ
	internal static bool IsEqual(int[] x, int[] y) {
		int d = 0;
		for (int i = 0; i < x.Length; ++i) {
			d |= x[i] ^ y[i];
		}
		return d == 0;
	}
}
