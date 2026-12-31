namespace Org.BouncyCastle.Math.EC.Sm9;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Element of F_p4 = F_p2[v]/(v^2 - u), i.e. v^2 = u, for SM9 (GM/T 0044.5-2016,
/// 1-2-4-12 tower). Written a + b*v with a the low and b the high (v-coefficient)
/// dimension, a, b in <see cref="Fp2"/>. Immutable: its thirty-two limbs, a's and then b's, are not
/// changed once it is made.
/// </summary>
/// <remarks>
/// The static methods compute on elements held in int arrays, as <see cref="Fp2"/>'s do, for
/// <see cref="Fp12"/>, with <c>MUL_SCRATCH</c> and <c>SQR_SCRATCH</c> limbs of scratch for the product
/// and the square. <c>mulWide</c>, <c>sqrWide</c> and <c>mulFp2Wide</c> give their results as
/// four wide values - see <c>Fp.WIDE</c> - the coefficients of 1, u, v and u v.
/// </remarks>
internal partial class Fp4 {
	internal const int SIZE = 2 * Fp2.SIZE;

	internal const int MUL_WIDE_SCRATCH = 6 * Fp.WIDE + 2 * Fp2.SIZE + Fp2.MUL_WIDE_SCRATCH;

	internal const int SQR_WIDE_SCRATCH = 6 * Fp.WIDE + Fp2.SIZE + Fp2.SQR_WIDE_SCRATCH;

	internal const int MUL_SCRATCH = 4 * Fp.WIDE + MUL_WIDE_SCRATCH;

	internal const int SQR_SCRATCH = 4 * Fp.WIDE + SQR_WIDE_SCRATCH;

	private const long M = 0xFFFFFFFFL;

	internal static readonly Fp4 ZERO = new Fp4(Fp2.ZERO, Fp2.ZERO);

	internal static readonly Fp4 ONE = new Fp4(Fp2.ONE, Fp2.ZERO);

	internal readonly int[] limbs;

	internal Fp4(Fp2 a, Fp2 b) {
		limbs = new int[SIZE];
		JavaSystem.Arraycopy(a.limbs, 0, limbs, 0, Fp2.SIZE);
		JavaSystem.Arraycopy(b.limbs, 0, limbs, Fp2.SIZE, Fp2.SIZE);
	}

	internal Fp4(int[] limbs) {
		this.limbs = limbs;
	}

	/// <summary>The constant term a.</summary>
	internal virtual Fp2 A() {
		return new Fp2(Arrays.CopyOfRange(limbs, 0, Fp2.SIZE));
	}

	/// <summary>The v coefficient b.</summary>
	internal virtual Fp2 B() {
		return new Fp2(Arrays.CopyOfRange(limbs, Fp2.SIZE, SIZE));
	}

	internal virtual Fp4 Add(Fp4 o) {
		int[] z = new int[SIZE];
		Add(limbs, 0, o.limbs, 0, z, 0);
		return new Fp4(z);
	}

	internal virtual Fp4 Subtract(Fp4 o) {
		int[] z = new int[SIZE];
		Sub(limbs, 0, o.limbs, 0, z, 0);
		return new Fp4(z);
	}

	//    Fp4 negate()
	//    {
	//        int[] z = new int[SIZE];
	//        Fp2.neg(limbs, 0, z, 0);
	//        Fp2.neg(limbs, Fp2.SIZE, z, Fp2.SIZE);
	//        return new Fp4(z);
	//    }
	internal virtual Fp4 Multiply(Fp4 o) {
		int[] z = new int[SIZE];
		Mul(limbs, 0, o.limbs, 0, z, 0, new int[MUL_SCRATCH], 0);
		return new Fp4(z);
	}

	internal virtual Fp4 Square() {
		int[] z = new int[SIZE];
		Sqr(limbs, 0, z, 0, new int[SQR_SCRATCH], 0);
		return new Fp4(z);
	}

	/// <summary>Multiply by v (v^2 = u): (a + b v) * v = b*u + a v.</summary>
	internal virtual Fp4 MulV() {
		int[] z = new int[SIZE];
		AddMulV(ZERO.limbs, 0, limbs, 0, z, 0);
		return new Fp4(z);
	}

	internal virtual Fp4 Invert() {
		// (a + b v)(a - b v) = a^2 - b^2 v^2 = a^2 - b^2 u  (in F_p2)
		Fp2 a = A();
		Fp2 b = B();
		Fp2 norm = a.Square().Subtract(b.Square().MulU());
		Fp2 ni = norm.Invert();
		return new Fp4(a.Multiply(ni), b.Negate().Multiply(ni));
	}

	internal static void Add(int[] x, int xOff, int[] y, int yOff, int[] z, int zOff) {
		Fp2.Add(x, xOff, y, yOff, z, zOff);
		Fp2.Add(x, xOff + Fp2.SIZE, y, yOff + Fp2.SIZE, z, zOff + Fp2.SIZE);
	}

	internal static void Sub(int[] x, int xOff, int[] y, int yOff, int[] z, int zOff) {
		Fp2.Sub(x, xOff, y, yOff, z, zOff);
		Fp2.Sub(x, xOff + Fp2.SIZE, y, yOff + Fp2.SIZE, z, zOff + Fp2.SIZE);
	}

	/// <summary>z = x + y v = (x.a + y.b u) + (x.b + y.a) v, v^2 being u. z may be x but not y.</summary>
	internal static void AddMulV(int[] x, int xOff, int[] y, int yOff, int[] z, int zOff) {
		Fp2.AddMulU(x, xOff, y, yOff + Fp2.SIZE, z, zOff);
		Fp2.Add(x, xOff + Fp2.SIZE, y, yOff, z, zOff + Fp2.SIZE);
	}

	/// <summary>
	/// z = x y: the four coefficients <c>mulWide</c> forms, each reduced once, where reducing its
	/// nine products in F_q would take nine reductions.
	/// </summary>
	internal static void Mul(int[] x, int xOff, int[] y, int yOff, int[] z, int zOff, int[] t, int tOff) {
		MulWide(x, xOff, y, yOff, t, tOff, t, tOff + 4 * Fp.WIDE);
		Reduce(t, tOff, z, zOff);
	}

	/// <summary>z = x^2: the four coefficients <c>sqrWide</c> forms, each reduced once.</summary>
	internal static void Sqr(int[] x, int xOff, int[] z, int zOff, int[] t, int tOff) {
		SqrWide(x, xOff, t, tOff, t, tOff + 4 * Fp.WIDE);
		Reduce(t, tOff, z, zOff);
	}

	/// <summary>
	/// zz = x y as four wide values, by Karatsuba's form: (a + b v)(c + d v)
	/// = (ac + bd u) + ((a + b)(c + d) - ac - bd) v, three F_p2 products formed as <c>Fp2.mulWide</c>
	/// forms them, with a + b and c + d reduced, and none of the four coefficients reduced. Each lies
	/// between -4q^2 and 5q^2. t is scratch of <c>MUL_WIDE_SCRATCH</c> limbs, which zz may not
	/// overlap.
	/// </summary>
	internal static void MulWide(int[] x, int xOff, int[] y, int yOff, int[] zz, int zzOff, int[] t, int tOff) {
		int bd = tOff + 2 * Fp.WIDE;
		int p = bd + 2 * Fp.WIDE;
		int s = p + 2 * Fp.WIDE;
		int r = s + Fp2.SIZE;
		int tt = r + Fp2.SIZE;
		Fp2.MulWide(x, xOff, y, yOff, t, tOff, t, tt);
		Fp2.MulWide(x, xOff + Fp2.SIZE, y, yOff + Fp2.SIZE, t, bd, t, tt);
		Fp2.Add(x, xOff, x, xOff + Fp2.SIZE, t, s);
		Fp2.Add(y, yOff, y, yOff + Fp2.SIZE, t, r);
		Fp2.MulWide(t, s, t, r, t, p, t, tt);
		Karatsuba(t, tOff, bd, p, zz, zzOff);
	}

	/// <summary>
	/// zz = x^2 as four wide values: (a + b v)^2 = (a^2 + b^2 u) + ((a + b)^2 - a^2 - b^2) v, three F_p2
	/// squares formed as <c>Fp2.sqrWide</c> forms them, and none of the four coefficients reduced.
	/// Each lies between -6q^2 and 5q^2. t is scratch of <c>SQR_WIDE_SCRATCH</c> limbs, which zz may
	/// not overlap.
	/// </summary>
	internal static void SqrWide(int[] x, int xOff, int[] zz, int zzOff, int[] t, int tOff) {
		int b2 = tOff + 2 * Fp.WIDE;
		int p = b2 + 2 * Fp.WIDE;
		int s = p + 2 * Fp.WIDE;
		int tt = s + Fp2.SIZE;
		Fp2.SqrWide(x, xOff, t, tOff, t, tt);
		Fp2.SqrWide(x, xOff + Fp2.SIZE, t, b2, t, tt);
		Fp2.Add(x, xOff, x, xOff + Fp2.SIZE, t, s);
		Fp2.SqrWide(t, s, t, p, t, tt);
		Karatsuba(t, tOff, b2, p, zz, zzOff);
	}

	/// <summary>
	/// zz = x l for l an element of F_p2, as four wide values: (a + b v) l = a l + b l v, two F_p2
	/// products formed as <c>Fp2.mulWide</c> forms them. t is scratch of
	/// <c>Fp2.MUL_WIDE_SCRATCH</c> limbs, which zz may not overlap.
	/// </summary>
	internal static void MulFp2Wide(int[] x, int xOff, int[] l, int lOff, int[] zz, int zzOff, int[] t, int tOff) {
		Fp2.MulWide(x, xOff, l, lOff, zz, zzOff, t, tOff);
		Fp2.MulWide(x, xOff + Fp2.SIZE, l, lOff, zz, zzOff + 2 * Fp.WIDE, t, tOff);
	}

	// zz = (ac + bd u) + (p - ac - bd) v, from the wide F_p2 values ac, bd and p in t: bd u being
	// -2 bd_1 + bd_0 u, the coefficient of 1 is ac_0 - 2 bd_1 and that of u is ac_1 + bd_0. The four
	// are formed together, a limb at a time, as Fp.combine forms each, the signed top limbs last
	private static void Karatsuba(int[] t, int ac, int bd, int p, int[] zz, int zzOff) {
		int w = Fp.WIDE;
		int top = 2 * Fp.SIZE;
		long c0 = 0;
		long c1 = 0;
		long c2 = 0;
		long c3 = 0;
		for (int i = 0; i < top; ++i) {
			long a0 = t[ac + i] & M;
			long a1 = t[ac + w + i] & M;
			long b0 = t[bd + i] & M;
			long b1 = t[bd + w + i] & M;
			c0 += a0 - (b1 << 1);
			zz[zzOff + i] = (int)c0;
			c0 >>= 32;
			c1 += a1 + b0;
			zz[zzOff + w + i] = (int)c1;
			c1 >>= 32;
			c2 += (t[p + i] & M) - a0 - b0;
			zz[zzOff + 2 * w + i] = (int)c2;
			c2 >>= 32;
			c3 += (t[p + w + i] & M) - a1 - b1;
			zz[zzOff + 3 * w + i] = (int)c3;
			c3 >>= 32;
		}
		long a0_1 = t[ac + top];
		long a1_1 = t[ac + w + top];
		long b0_1 = t[bd + top];
		long b1_1 = t[bd + w + top];
		zz[zzOff + top] = (int)(c0 + a0_1 - (b1_1 << 1));
		zz[zzOff + w + top] = (int)(c1 + a1_1 + b0_1);
		zz[zzOff + 2 * w + top] = (int)(c2 + t[p + top] - a0_1 - b0_1);
		zz[zzOff + 3 * w + top] = (int)(c3 + t[p + w + top] - a1_1 - b1_1);
	}

	// z = the element of F_p4 whose four coefficients are the wide values from xxOff in xx
	private static void Reduce(int[] xx, int xxOff, int[] z, int zOff) {
		for (int i = 0; i < 4; ++i) {
			Fp.ReduceWide(xx, xxOff + i * Fp.WIDE, z, zOff + i * Fp.SIZE);
		}
	}

	public override bool Equals(object other) {
		if ((object)this == (object)other) {
			return true;
		}
		if (!(other is Fp4)) {
			return false;
		}
		return Fp2.IsEqual(limbs, ((Fp4)other).limbs);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(limbs);
	}
}
