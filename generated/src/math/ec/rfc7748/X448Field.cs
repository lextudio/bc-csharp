namespace Org.BouncyCastle.Math.EC.Rfc7748;

using Org.BouncyCastle.Sharpen;
using Mod = Org.BouncyCastle.Math.Raw.Mod;

public abstract partial class X448Field {
	public const int Size = 16;

	private const int M28 = 0x0FFFFFFF;

	private const long U32 = 0xFFFFFFFFL;

	private static readonly int[] P32 = new int[] { unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF) };

	protected X448Field() {
	}

	public static void Add(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < Size; ++i) {
			z_[i] = x_[i] + y_[i];
		}
	}

	public static void AddOne(uint[] z) {
		int[] z_ = ((int[])(object)z);
		z_[0] += 1;
	}

	public static void AddOne(uint[] z, int zOff) {
		int[] z_ = ((int[])(object)z);
		z_[zOff] += 1;
	}

	//    public static void apm(int[] x, int[] y, int[] zp, int[] zm)
	//    {
	//        for (int i = 0; i < SIZE; ++i)
	//        {
	//            int xi = x[i], yi = y[i];
	//            zp[i] = xi + yi;
	//            zm[i] = xi - yi;
	//        }
	//    }
	public static int AreEqual(uint[] x, uint[] y) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int d = 0;
		for (int i = 0; i < Size; ++i) {
			d |= x_[i] ^ y_[i];
		}
		return ((d - 1) & ~d) >> 31;
	}

	public static bool AreEqualVar(uint[] x, uint[] y) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		return 0 != AreEqual((uint[])(object)(x_), (uint[])(object)(y_));
	}

	public static void Carry(uint[] z) {
		int[] z_ = ((int[])(object)z);
		int z0 = z_[0];
		int z1 = z_[1];
		int z2 = z_[2];
		int z3 = z_[3];
		int z4 = z_[4];
		int z5 = z_[5];
		int z6 = z_[6];
		int z7 = z_[7];
		int z8 = z_[8];
		int z9 = z_[9];
		int z10 = z_[10];
		int z11 = z_[11];
		int z12 = z_[12];
		int z13 = z_[13];
		int z14 = z_[14];
		int z15 = z_[15];
		z1 += (z0 >>> 28);
		z0 &= M28;
		z5 += (z4 >>> 28);
		z4 &= M28;
		z9 += (z8 >>> 28);
		z8 &= M28;
		z13 += (z12 >>> 28);
		z12 &= M28;
		z2 += (z1 >>> 28);
		z1 &= M28;
		z6 += (z5 >>> 28);
		z5 &= M28;
		z10 += (z9 >>> 28);
		z9 &= M28;
		z14 += (z13 >>> 28);
		z13 &= M28;
		z3 += (z2 >>> 28);
		z2 &= M28;
		z7 += (z6 >>> 28);
		z6 &= M28;
		z11 += (z10 >>> 28);
		z10 &= M28;
		z15 += (z14 >>> 28);
		z14 &= M28;
		int t = z15 >>> 28;
		z15 &= M28;
		z0 += t;
		z8 += t;
		z4 += (z3 >>> 28);
		z3 &= M28;
		z8 += (z7 >>> 28);
		z7 &= M28;
		z12 += (z11 >>> 28);
		z11 &= M28;
		z1 += (z0 >>> 28);
		z0 &= M28;
		z5 += (z4 >>> 28);
		z4 &= M28;
		z9 += (z8 >>> 28);
		z8 &= M28;
		z13 += (z12 >>> 28);
		z12 &= M28;
		z_[0] = z0;
		z_[1] = z1;
		z_[2] = z2;
		z_[3] = z3;
		z_[4] = z4;
		z_[5] = z5;
		z_[6] = z6;
		z_[7] = z7;
		z_[8] = z8;
		z_[9] = z9;
		z_[10] = z10;
		z_[11] = z11;
		z_[12] = z12;
		z_[13] = z13;
		z_[14] = z14;
		z_[15] = z15;
	}

	/// <summary>
	/// Conditionally copy a value: copy x to z if the condition is -1 (all bits set), leave z unchanged if 0.
	/// </summary>
	/// <param name="cond">-1 (all bits set) to copy, or 0 to leave z unchanged. No other value is valid.</param>
	/// <param name="x">the source.</param>
	/// <param name="xOff">the offset into the source.</param>
	/// <param name="z">the destination.</param>
	/// <param name="zOff">the offset into the destination.</param>
	public static void CMov(int cond, uint[] x, int xOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		//        assert 0 == cond || -1 == cond;
		for (int i = 0; i < Size; ++i) {
			int z_i = z_[zOff + i];
			int diff = z_i ^ x_[xOff + i];
			z_i ^= (diff & cond);
			z_[zOff + i] = z_i;
		}
	}

	/// <summary>Conditionally negate a value, in place.</summary>
	/// <param name="negate">1 to negate the value, or 0 to leave it unchanged. No other value is valid.</param>
	/// <param name="z">the value, which is updated.</param>
	public static void CNegate(int negate, uint[] z) {
		int[] z_ = ((int[])(object)z);
		//        assert negate >>> 1 == 0;
		int[] t = ((int[])(object)Create());
		Sub((uint[])(object)(t), (uint[])(object)(z_), (uint[])(object)(t));
		CMov(-negate, (uint[])(object)(t), 0, (uint[])(object)(z_), 0);
	}

	public static void Copy(uint[] x, int xOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < Size; ++i) {
			z_[zOff + i] = x_[xOff + i];
		}
	}

	public static uint[] Create() {
		return (uint[])(object)(new int[Size]);
	}

	public static uint[] CreateTable(int n) {
		return (uint[])(object)(new int[Size * n]);
	}

	/// <summary>Conditionally swap two values.</summary>
	/// <param name="swap">1 to swap the values, or 0 to leave them unchanged. No other value is valid.</param>
	/// <param name="a">the first value.</param>
	/// <param name="b">the second value.</param>
	public static void CSwap(int swap, uint[] a, uint[] b) {
		int[] a_ = ((int[])(object)a);
		int[] b_ = ((int[])(object)b);
		//        assert swap >>> 1 == 0;
		//        assert a != b;
		int mask = 0 - swap;
		for (int i = 0; i < Size; ++i) {
			int ai = a_[i];
			int bi = b_[i];
			int dummy = mask & (ai ^ bi);
			a_[i] = ai ^ dummy;
			b_[i] = bi ^ dummy;
		}
	}

	/// <remarks>Deprecated. Use <see cref="X448Field.Decode448"/> instead.</remarks>
	public static void Decode(byte[] x, uint[] z) {
		int[] z_ = ((int[])(object)z);
		Decode448(x, 0, (uint[])(object)(z_), 0);
	}

	/// <remarks>Deprecated. Use <see cref="X448Field.Decode448"/> instead.</remarks>
	public static void Decode(byte[] x, int xOff, uint[] z) {
		int[] z_ = ((int[])(object)z);
		Decode448(x, xOff, (uint[])(object)(z_), 0);
	}

	/// <remarks>Deprecated. Use <see cref="X448Field.Decode448"/> instead.</remarks>
	public static void Decode(byte[] x, int xOff, uint[] z, int zOff) {
		int[] z_ = ((int[])(object)z);
		Decode448(x, xOff, (uint[])(object)(z_), zOff);
	}

	/// <remarks>Deprecated. Use <see cref="X448Field.Decode448"/> instead.</remarks>
	public static void Decode(uint[] x, int xOff, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		Decode448((uint[])(object)(x_), xOff, (uint[])(object)(z_), 0);
	}

	private static void Decode224(int[] x, int xOff, int[] z, int zOff) {
		int x0 = x[xOff + 0];
		int x1 = x[xOff + 1];
		int x2 = x[xOff + 2];
		int x3 = x[xOff + 3];
		int x4 = x[xOff + 4];
		int x5 = x[xOff + 5];
		int x6 = x[xOff + 6];
		z[zOff + 0] = x0 & M28;
		z[zOff + 1] = (x0 >>> 28 | x1 << 4) & M28;
		z[zOff + 2] = (x1 >>> 24 | x2 << 8) & M28;
		z[zOff + 3] = (x2 >>> 20 | x3 << 12) & M28;
		z[zOff + 4] = (x3 >>> 16 | x4 << 16) & M28;
		z[zOff + 5] = (x4 >>> 12 | x5 << 20) & M28;
		z[zOff + 6] = (x5 >>> 8 | x6 << 24) & M28;
		z[zOff + 7] = x6 >>> 4;
	}

	private static int Decode24(byte[] bs, int off) {
		int n = bs[off] & 0xFF;
		n |= (bs[++off] & 0xFF) << 8;
		n |= (bs[++off] & 0xFF) << 16;
		return n;
	}

	internal static int Decode32(byte[] bs, int off) {
		int n = bs[off] & 0xFF;
		n |= (bs[++off] & 0xFF) << 8;
		n |= (bs[++off] & 0xFF) << 16;
		n |= (sbyte)bs[++off] << 24;
		return n;
	}

	public static void Decode448(byte[] x, uint[] z) {
		int[] z_ = ((int[])(object)z);
		Decode448(x, 0, (uint[])(object)(z_), 0);
	}

	public static void Decode448(byte[] x, int xOff, uint[] z, int zOff) {
		int[] z_ = ((int[])(object)z);
		Decode56(x, xOff, z_, zOff);
		Decode56(x, xOff + 7, z_, zOff + 2);
		Decode56(x, xOff + 14, z_, zOff + 4);
		Decode56(x, xOff + 21, z_, zOff + 6);
		Decode56(x, xOff + 28, z_, zOff + 8);
		Decode56(x, xOff + 35, z_, zOff + 10);
		Decode56(x, xOff + 42, z_, zOff + 12);
		Decode56(x, xOff + 49, z_, zOff + 14);
	}

	public static void Decode448(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		Decode448((uint[])(object)(x_), 0, (uint[])(object)(z_), 0);
	}

	public static void Decode448(uint[] x, int xOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		Decode224(x_, xOff, z_, zOff);
		Decode224(x_, xOff + 7, z_, zOff + 8);
	}

	private static void Decode56(byte[] bs, int off, int[] z, int zOff) {
		int lo = Decode32(bs, off);
		int hi = Decode24(bs, off + 4);
		z[zOff] = lo & M28;
		z[zOff + 1] = (lo >>> 28) | (hi << 4);
	}

	public static void Encode(uint[] x, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		Encode224(x_, 0, z_, zOff);
		Encode224(x_, 8, z_, zOff + 7);
	}

	public static void Encode(uint[] x, byte[] z) {
		int[] x_ = ((int[])(object)x);
		Encode56(x_, 0, z, 0);
		Encode56(x_, 2, z, 7);
		Encode56(x_, 4, z, 14);
		Encode56(x_, 6, z, 21);
		Encode56(x_, 8, z, 28);
		Encode56(x_, 10, z, 35);
		Encode56(x_, 12, z, 42);
		Encode56(x_, 14, z, 49);
	}

	public static void Encode(uint[] x, byte[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		Encode56(x_, 0, z, zOff);
		Encode56(x_, 2, z, zOff + 7);
		Encode56(x_, 4, z, zOff + 14);
		Encode56(x_, 6, z, zOff + 21);
		Encode56(x_, 8, z, zOff + 28);
		Encode56(x_, 10, z, zOff + 35);
		Encode56(x_, 12, z, zOff + 42);
		Encode56(x_, 14, z, zOff + 49);
	}

	public static void Encode(uint[] x, int xOff, byte[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		Encode56(x_, xOff, z, zOff);
		Encode56(x_, xOff + 2, z, zOff + 7);
		Encode56(x_, xOff + 4, z, zOff + 14);
		Encode56(x_, xOff + 6, z, zOff + 21);
		Encode56(x_, xOff + 8, z, zOff + 28);
		Encode56(x_, xOff + 10, z, zOff + 35);
		Encode56(x_, xOff + 12, z, zOff + 42);
		Encode56(x_, xOff + 14, z, zOff + 49);
	}

	private static void Encode224(int[] x, int xOff, int[] @is, int off) {
		int x0 = x[xOff + 0];
		int x1 = x[xOff + 1];
		int x2 = x[xOff + 2];
		int x3 = x[xOff + 3];
		int x4 = x[xOff + 4];
		int x5 = x[xOff + 5];
		int x6 = x[xOff + 6];
		int x7 = x[xOff + 7];
		@is[off + 0] = x0 | (x1 << 28);
		@is[off + 1] = (x1 >>> 4) | (x2 << 24);
		@is[off + 2] = (x2 >>> 8) | (x3 << 20);
		@is[off + 3] = (x3 >>> 12) | (x4 << 16);
		@is[off + 4] = (x4 >>> 16) | (x5 << 12);
		@is[off + 5] = (x5 >>> 20) | (x6 << 8);
		@is[off + 6] = (x6 >>> 24) | (x7 << 4);
	}

	private static void Encode24(int n, byte[] bs, int off) {
		bs[off] = (byte)n;
		bs[++off] = (byte)(n >>> 8);
		bs[++off] = (byte)(n >>> 16);
	}

	private static void Encode32(int n, byte[] bs, int off) {
		bs[off] = (byte)n;
		bs[++off] = (byte)(n >>> 8);
		bs[++off] = (byte)(n >>> 16);
		bs[++off] = (byte)(n >>> 24);
	}

	private static void Encode56(int[] x, int xOff, byte[] bs, int off) {
		int lo = x[xOff];
		int hi = x[xOff + 1];
		Encode32(lo | (hi << 28), bs, off);
		Encode24(hi >>> 4, bs, off + 4);
	}

	public static void Inv(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		//        int[] t = create();
		//        powPm3d4(x, t);
		//        sqr(t, 2, t);
		//        mul(t, x, z);
		int[] t = ((int[])(object)Create());
		int[] u = new int[14];
		Copy((uint[])(object)(x_), 0, (uint[])(object)(t), 0);
		Normalize((uint[])(object)(t));
		Encode((uint[])(object)(t), (uint[])(object)(u), 0);
		Mod.ModOddInverse(P32, u, u);
		Decode448((uint[])(object)(u), (uint[])(object)(z_));
	}

	public static void InvVar(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] t = ((int[])(object)Create());
		int[] u = new int[14];
		Copy((uint[])(object)(x_), 0, (uint[])(object)(t), 0);
		Normalize((uint[])(object)(t));
		Encode((uint[])(object)(t), (uint[])(object)(u), 0);
		Mod.ModOddInverseVar(P32, u, u);
		Decode448((uint[])(object)(u), (uint[])(object)(z_));
	}

	public static int IsOne(uint[] x) {
		int[] x_ = ((int[])(object)x);
		int d = x_[0] ^ 1;
		for (int i = 1; i < Size; ++i) {
			d |= x_[i];
		}
		return ((d - 1) & ~d) >> 31;
	}

	public static bool IsOneVar(uint[] x) {
		int[] x_ = ((int[])(object)x);
		return 0 != IsOne((uint[])(object)(x_));
	}

	public static int IsZero(uint[] x) {
		int[] x_ = ((int[])(object)x);
		int d = 0;
		for (int i = 0; i < Size; ++i) {
			d |= x_[i];
		}
		return ((d - 1) & ~d) >> 31;
	}

	public static bool IsZeroVar(uint[] x) {
		int[] x_ = ((int[])(object)x);
		return 0 != IsZero((uint[])(object)(x_));
	}

	public static void Mul(uint[] x, uint y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		long y_ = y;
		int[] z_ = ((int[])(object)z);
		int x0 = x_[0];
		int x1 = x_[1];
		int x2 = x_[2];
		int x3 = x_[3];
		int x4 = x_[4];
		int x5 = x_[5];
		int x6 = x_[6];
		int x7 = x_[7];
		int x8 = x_[8];
		int x9 = x_[9];
		int x10 = x_[10];
		int x11 = x_[11];
		int x12 = x_[12];
		int x13 = x_[13];
		int x14 = x_[14];
		int x15 = x_[15];
		int z0;
		int z1;
		int z4;
		int z5;
		int z8;
		int z9;
		int z12;
		int z13;
		long c;
		long d;
		long e;
		long f;
		// Four carry chains, starting at limbs 0, 4, 8, 12 and each ending in the next one's first limb
		c = (long)x0 * y_;
		z0 = (int)c & M28;
		c >>>= 28;
		d = (long)x4 * y_;
		z4 = (int)d & M28;
		d >>>= 28;
		e = (long)x8 * y_;
		z8 = (int)e & M28;
		e >>>= 28;
		f = (long)x12 * y_;
		z12 = (int)f & M28;
		f >>>= 28;
		c += (long)x1 * y_;
		z1 = (int)c & M28;
		c >>>= 28;
		d += (long)x5 * y_;
		z5 = (int)d & M28;
		d >>>= 28;
		e += (long)x9 * y_;
		z9 = (int)e & M28;
		e >>>= 28;
		f += (long)x13 * y_;
		z13 = (int)f & M28;
		f >>>= 28;
		c += (long)x2 * y_;
		z_[2] = (int)c & M28;
		c >>>= 28;
		d += (long)x6 * y_;
		z_[6] = (int)d & M28;
		d >>>= 28;
		e += (long)x10 * y_;
		z_[10] = (int)e & M28;
		e >>>= 28;
		f += (long)x14 * y_;
		z_[14] = (int)f & M28;
		f >>>= 28;
		c += (long)x3 * y_;
		z_[3] = (int)c & M28;
		c >>>= 28;
		d += (long)x7 * y_;
		z_[7] = (int)d & M28;
		d >>>= 28;
		e += (long)x11 * y_;
		z_[11] = (int)e & M28;
		e >>>= 28;
		f += (long)x15 * y_;
		z_[15] = (int)f & M28;
		f >>>= 28;
		// The last chain ends at 2^448, which is 2^224 + 1
		c += z4;
		d += z8 + f;
		e += z12;
		f += z0;
		// One more step (as at the end of carry), so that for small y the result is no further out of range
		z_[0] = (int)f & M28;
		z_[1] = z1 + (int)(f >>> 28);
		z_[4] = (int)c & M28;
		z_[5] = z5 + (int)(c >>> 28);
		z_[8] = (int)d & M28;
		z_[9] = z9 + (int)(d >>> 28);
		z_[12] = (int)e & M28;
		z_[13] = z13 + (int)(e >>> 28);
	}

	public static void Mul(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int x0 = x_[0];
		int x1 = x_[1];
		int x2 = x_[2];
		int x3 = x_[3];
		int x4 = x_[4];
		int x5 = x_[5];
		int x6 = x_[6];
		int x7 = x_[7];
		int u0 = x_[8];
		int u1 = x_[9];
		int u2 = x_[10];
		int u3 = x_[11];
		int u4 = x_[12];
		int u5 = x_[13];
		int u6 = x_[14];
		int u7 = x_[15];
		int y0 = y_[0];
		int y1 = y_[1];
		int y2 = y_[2];
		int y3 = y_[3];
		int y4 = y_[4];
		int y5 = y_[5];
		int y6 = y_[6];
		int y7 = y_[7];
		int v0 = y_[8];
		int v1 = y_[9];
		int v2 = y_[10];
		int v3 = y_[11];
		int v4 = y_[12];
		int v5 = y_[13];
		int v6 = y_[14];
		int v7 = y_[15];
		int s0 = x0 + u0;
		int s1 = x1 + u1;
		int s2 = x2 + u2;
		int s3 = x3 + u3;
		int s4 = x4 + u4;
		int s5 = x5 + u5;
		int s6 = x6 + u6;
		int s7 = x7 + u7;
		int t0 = y0 + v0;
		int t1 = y1 + v1;
		int t2 = y2 + v2;
		int t3 = y3 + v3;
		int t4 = y4 + v4;
		int t5 = y5 + v5;
		int t6 = y6 + v6;
		int t7 = y7 + v7;
		int z0;
		int z1;
		int z2;
		int z3;
		int z4;
		int z5;
		int z6;
		int z7;
		int z8;
		int z9;
		int z10;
		int z11;
		int z12;
		int z13;
		int z14;
		int z15;
		long c;
		long d;
		long f0 = (long)x0 * y0;
		long f8 = (long)x7 * y1 + (long)x6 * y2 + (long)x5 * y3 + (long)x4 * y4 + (long)x3 * y5 + (long)x2 * y6 + (long)x1 * y7;
		long g0 = (long)u0 * v0;
		long g8 = (long)u7 * v1 + (long)u6 * v2 + (long)u5 * v3 + (long)u4 * v4 + (long)u3 * v5 + (long)u2 * v6 + (long)u1 * v7;
		long h0 = (long)s0 * t0;
		long h8 = (long)s7 * t1 + (long)s6 * t2 + (long)s5 * t3 + (long)s4 * t4 + (long)s3 * t5 + (long)s2 * t6 + (long)s1 * t7;
		c = f0 + g0 + h8 - f8;
		z0 = (int)c & M28;
		c >>>= 28;
		d = g8 + h0 - f0 + h8;
		z8 = (int)d & M28;
		d >>>= 28;
		long f1 = (long)x1 * y0 + (long)x0 * y1;
		long f9 = (long)x7 * y2 + (long)x6 * y3 + (long)x5 * y4 + (long)x4 * y5 + (long)x3 * y6 + (long)x2 * y7;
		long g1 = (long)u1 * v0 + (long)u0 * v1;
		long g9 = (long)u7 * v2 + (long)u6 * v3 + (long)u5 * v4 + (long)u4 * v5 + (long)u3 * v6 + (long)u2 * v7;
		long h1 = (long)s1 * t0 + (long)s0 * t1;
		long h9 = (long)s7 * t2 + (long)s6 * t3 + (long)s5 * t4 + (long)s4 * t5 + (long)s3 * t6 + (long)s2 * t7;
		c += f1 + g1 + h9 - f9;
		z1 = (int)c & M28;
		c >>>= 28;
		d += g9 + h1 - f1 + h9;
		z9 = (int)d & M28;
		d >>>= 28;
		long f2 = (long)x2 * y0 + (long)x1 * y1 + (long)x0 * y2;
		long f10 = (long)x7 * y3 + (long)x6 * y4 + (long)x5 * y5 + (long)x4 * y6 + (long)x3 * y7;
		long g2 = (long)u2 * v0 + (long)u1 * v1 + (long)u0 * v2;
		long g10 = (long)u7 * v3 + (long)u6 * v4 + (long)u5 * v5 + (long)u4 * v6 + (long)u3 * v7;
		long h2 = (long)s2 * t0 + (long)s1 * t1 + (long)s0 * t2;
		long h10 = (long)s7 * t3 + (long)s6 * t4 + (long)s5 * t5 + (long)s4 * t6 + (long)s3 * t7;
		c += f2 + g2 + h10 - f10;
		z2 = (int)c & M28;
		c >>>= 28;
		d += g10 + h2 - f2 + h10;
		z10 = (int)d & M28;
		d >>>= 28;
		long f3 = (long)x3 * y0 + (long)x2 * y1 + (long)x1 * y2 + (long)x0 * y3;
		long f11 = (long)x7 * y4 + (long)x6 * y5 + (long)x5 * y6 + (long)x4 * y7;
		long g3 = (long)u3 * v0 + (long)u2 * v1 + (long)u1 * v2 + (long)u0 * v3;
		long g11 = (long)u7 * v4 + (long)u6 * v5 + (long)u5 * v6 + (long)u4 * v7;
		long h3 = (long)s3 * t0 + (long)s2 * t1 + (long)s1 * t2 + (long)s0 * t3;
		long h11 = (long)s7 * t4 + (long)s6 * t5 + (long)s5 * t6 + (long)s4 * t7;
		c += f3 + g3 + h11 - f11;
		z3 = (int)c & M28;
		c >>>= 28;
		d += g11 + h3 - f3 + h11;
		z11 = (int)d & M28;
		d >>>= 28;
		long f4 = (long)x4 * y0 + (long)x3 * y1 + (long)x2 * y2 + (long)x1 * y3 + (long)x0 * y4;
		long f12 = (long)x7 * y5 + (long)x6 * y6 + (long)x5 * y7;
		long g4 = (long)u4 * v0 + (long)u3 * v1 + (long)u2 * v2 + (long)u1 * v3 + (long)u0 * v4;
		long g12 = (long)u7 * v5 + (long)u6 * v6 + (long)u5 * v7;
		long h4 = (long)s4 * t0 + (long)s3 * t1 + (long)s2 * t2 + (long)s1 * t3 + (long)s0 * t4;
		long h12 = (long)s7 * t5 + (long)s6 * t6 + (long)s5 * t7;
		c += f4 + g4 + h12 - f12;
		z4 = (int)c & M28;
		c >>>= 28;
		d += g12 + h4 - f4 + h12;
		z12 = (int)d & M28;
		d >>>= 28;
		long f5 = (long)x5 * y0 + (long)x4 * y1 + (long)x3 * y2 + (long)x2 * y3 + (long)x1 * y4 + (long)x0 * y5;
		long f13 = (long)x7 * y6 + (long)x6 * y7;
		long g5 = (long)u5 * v0 + (long)u4 * v1 + (long)u3 * v2 + (long)u2 * v3 + (long)u1 * v4 + (long)u0 * v5;
		long g13 = (long)u7 * v6 + (long)u6 * v7;
		long h5 = (long)s5 * t0 + (long)s4 * t1 + (long)s3 * t2 + (long)s2 * t3 + (long)s1 * t4 + (long)s0 * t5;
		long h13 = (long)s7 * t6 + (long)s6 * t7;
		c += f5 + g5 + h13 - f13;
		z5 = (int)c & M28;
		c >>>= 28;
		d += g13 + h5 - f5 + h13;
		z13 = (int)d & M28;
		d >>>= 28;
		long f6 = (long)x6 * y0 + (long)x5 * y1 + (long)x4 * y2 + (long)x3 * y3 + (long)x2 * y4 + (long)x1 * y5 + (long)x0 * y6;
		long f14 = (long)x7 * y7;
		long g6 = (long)u6 * v0 + (long)u5 * v1 + (long)u4 * v2 + (long)u3 * v3 + (long)u2 * v4 + (long)u1 * v5 + (long)u0 * v6;
		long g14 = (long)u7 * v7;
		long h6 = (long)s6 * t0 + (long)s5 * t1 + (long)s4 * t2 + (long)s3 * t3 + (long)s2 * t4 + (long)s1 * t5 + (long)s0 * t6;
		long h14 = (long)s7 * t7;
		c += f6 + g6 + h14 - f14;
		z6 = (int)c & M28;
		c >>>= 28;
		d += g14 + h6 - f6 + h14;
		z14 = (int)d & M28;
		d >>>= 28;
		long f7 = (long)x7 * y0 + (long)x6 * y1 + (long)x5 * y2 + (long)x4 * y3 + (long)x3 * y4 + (long)x2 * y5 + (long)x1 * y6 + (long)x0 * y7;
		long g7 = (long)u7 * v0 + (long)u6 * v1 + (long)u5 * v2 + (long)u4 * v3 + (long)u3 * v4 + (long)u2 * v5 + (long)u1 * v6 + (long)u0 * v7;
		long h7 = (long)s7 * t0 + (long)s6 * t1 + (long)s5 * t2 + (long)s4 * t3 + (long)s3 * t4 + (long)s2 * t5 + (long)s1 * t6 + (long)s0 * t7;
		c += f7 + g7;
		z7 = (int)c & M28;
		c >>>= 28;
		d += h7 - f7;
		z15 = (int)d & M28;
		d >>>= 28;
		c += d;
		c += z8;
		z8 = (int)c & M28;
		c >>>= 28;
		d += z0;
		z0 = (int)d & M28;
		d >>>= 28;
		z9 += (int)c;
		z1 += (int)d;
		z_[0] = z0;
		z_[1] = z1;
		z_[2] = z2;
		z_[3] = z3;
		z_[4] = z4;
		z_[5] = z5;
		z_[6] = z6;
		z_[7] = z7;
		z_[8] = z8;
		z_[9] = z9;
		z_[10] = z10;
		z_[11] = z11;
		z_[12] = z12;
		z_[13] = z13;
		z_[14] = z14;
		z_[15] = z15;
	}

	public static void Negate(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] zero = ((int[])(object)Create());
		Sub((uint[])(object)(zero), (uint[])(object)(x_), (uint[])(object)(z_));
	}

	public static void Normalize(uint[] z) {
		int[] z_ = ((int[])(object)z);
		//        int x = ((z[15] >>> (28 - 1)) & 1);
		Reduce(z_, 1);
		Reduce(z_, -1);
		//        assert z[15] >>> 28 == 0;
	}

	public static void One(uint[] z) {
		int[] z_ = ((int[])(object)z);
		z_[0] = 1;
		for (int i = 1; i < Size; ++i) {
			z_[i] = 0;
		}
	}

	private static void PowPm3d4(int[] x, int[] z) {
		// z = x^((p-3)/4) = x^(2^446 - 2^222 - 1)
		// (223 1s) (1 0s) (222 1s)
		// Addition chain: 1 2 3 6 9 18 19 37 74 111 [222] [223]
		int[] x2 = ((int[])(object)Create());
		Sqr((uint[])(object)(x), (uint[])(object)(x2));
		Mul((uint[])(object)(x), (uint[])(object)(x2), (uint[])(object)(x2));
		int[] x3 = ((int[])(object)Create());
		Sqr((uint[])(object)(x2), (uint[])(object)(x3));
		Mul((uint[])(object)(x), (uint[])(object)(x3), (uint[])(object)(x3));
		int[] x6 = ((int[])(object)Create());
		Sqr((uint[])(object)(x3), 3, (uint[])(object)(x6));
		Mul((uint[])(object)(x3), (uint[])(object)(x6), (uint[])(object)(x6));
		int[] x9 = ((int[])(object)Create());
		Sqr((uint[])(object)(x6), 3, (uint[])(object)(x9));
		Mul((uint[])(object)(x3), (uint[])(object)(x9), (uint[])(object)(x9));
		int[] x18 = ((int[])(object)Create());
		Sqr((uint[])(object)(x9), 9, (uint[])(object)(x18));
		Mul((uint[])(object)(x9), (uint[])(object)(x18), (uint[])(object)(x18));
		int[] x19 = ((int[])(object)Create());
		Sqr((uint[])(object)(x18), (uint[])(object)(x19));
		Mul((uint[])(object)(x), (uint[])(object)(x19), (uint[])(object)(x19));
		int[] x37 = ((int[])(object)Create());
		Sqr((uint[])(object)(x19), 18, (uint[])(object)(x37));
		Mul((uint[])(object)(x18), (uint[])(object)(x37), (uint[])(object)(x37));
		int[] x74 = ((int[])(object)Create());
		Sqr((uint[])(object)(x37), 37, (uint[])(object)(x74));
		Mul((uint[])(object)(x37), (uint[])(object)(x74), (uint[])(object)(x74));
		int[] x111 = ((int[])(object)Create());
		Sqr((uint[])(object)(x74), 37, (uint[])(object)(x111));
		Mul((uint[])(object)(x37), (uint[])(object)(x111), (uint[])(object)(x111));
		int[] x222 = ((int[])(object)Create());
		Sqr((uint[])(object)(x111), 111, (uint[])(object)(x222));
		Mul((uint[])(object)(x111), (uint[])(object)(x222), (uint[])(object)(x222));
		int[] x223 = ((int[])(object)Create());
		Sqr((uint[])(object)(x222), (uint[])(object)(x223));
		Mul((uint[])(object)(x), (uint[])(object)(x223), (uint[])(object)(x223));
		int[] t = ((int[])(object)Create());
		Sqr((uint[])(object)(x223), 223, (uint[])(object)(t));
		Mul((uint[])(object)(t), (uint[])(object)(x222), (uint[])(object)(z));
	}

	private static void Reduce(int[] z, int x) {
		int t = z[15];
		int z15 = t & M28;
		t = (t >>> 28) + x;
		long cc = t;
		for (int i = 0; i < 8; ++i) {
			cc += z[i] & U32;
			z[i] = (int)cc & M28;
			cc >>= 28;
		}
		cc += t;
		for (int i = 8; i < 15; ++i) {
			cc += z[i] & U32;
			z[i] = (int)cc & M28;
			cc >>= 28;
		}
		z[15] = z15 + (int)cc;
	}

	public static void Sqr(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int x0 = x_[0];
		int x1 = x_[1];
		int x2 = x_[2];
		int x3 = x_[3];
		int x4 = x_[4];
		int x5 = x_[5];
		int x6 = x_[6];
		int x7 = x_[7];
		int u0 = x_[8];
		int u1 = x_[9];
		int u2 = x_[10];
		int u3 = x_[11];
		int u4 = x_[12];
		int u5 = x_[13];
		int u6 = x_[14];
		int u7 = x_[15];
		int x0_2 = x0 * 2;
		int x1_2 = x1 * 2;
		int x2_2 = x2 * 2;
		int x3_2 = x3 * 2;
		int x4_2 = x4 * 2;
		int x5_2 = x5 * 2;
		int x6_2 = x6 * 2;
		int u0_2 = u0 * 2;
		int u1_2 = u1 * 2;
		int u2_2 = u2 * 2;
		int u3_2 = u3 * 2;
		int u4_2 = u4 * 2;
		int u5_2 = u5 * 2;
		int u6_2 = u6 * 2;
		int s0 = x0 + u0;
		int s1 = x1 + u1;
		int s2 = x2 + u2;
		int s3 = x3 + u3;
		int s4 = x4 + u4;
		int s5 = x5 + u5;
		int s6 = x6 + u6;
		int s7 = x7 + u7;
		/*
		 * NOTE: Currently s1_2 and/or s5_2 might reach 0x80000000 (because our carry chains land at
		 * x[1], x[5], x[9], x[13]). So extra care is needed to ensure they are treated as unsigned
		 * multiplicands below. To avoid depending on the precise carry chains, we assume this
		 * affects all the s?_2 variables.
		 */
		int s0_2 = s0 * 2;
		int s1_2 = s1 * 2;
		int s2_2 = s2 * 2;
		int s3_2 = s3 * 2;
		int s4_2 = s4 * 2;
		int s5_2 = s5 * 2;
		int s6_2 = s6 * 2;
		int z0;
		int z1;
		int z2;
		int z3;
		int z4;
		int z5;
		int z6;
		int z7;
		int z8;
		int z9;
		int z10;
		int z11;
		int z12;
		int z13;
		int z14;
		int z15;
		long c;
		long d;
		long f0 = (long)x0 * x0;
		long f8 = (long)x7 * x1_2 + (long)x6 * x2_2 + (long)x5 * x3_2 + (long)x4 * x4;
		long g0 = (long)u0 * u0;
		long g8 = (long)u7 * u1_2 + (long)u6 * u2_2 + (long)u5 * u3_2 + (long)u4 * u4;
		long h0 = (long)s0 * s0;
		long h8 = (long)s7 * (s1_2 & U32) + (long)s6 * (s2_2 & U32) + (long)s5 * (s3_2 & U32) + (long)s4 * s4;
		c = f0 + g0 + h8 - f8;
		z0 = (int)c & M28;
		c >>>= 28;
		d = g8 + h0 - f0 + h8;
		z8 = (int)d & M28;
		d >>>= 28;
		long f1 = (long)x1 * x0_2;
		long f9 = (long)x7 * x2_2 + (long)x6 * x3_2 + (long)x5 * x4_2;
		long g1 = (long)u1 * u0_2;
		long g9 = (long)u7 * u2_2 + (long)u6 * u3_2 + (long)u5 * u4_2;
		long h1 = (long)s1 * (s0_2 & U32);
		long h9 = (long)s7 * (s2_2 & U32) + (long)s6 * (s3_2 & U32) + (long)s5 * (s4_2 & U32);
		c += f1 + g1 + h9 - f9;
		z1 = (int)c & M28;
		c >>>= 28;
		d += g9 + h1 - f1 + h9;
		z9 = (int)d & M28;
		d >>>= 28;
		long f2 = (long)x2 * x0_2 + (long)x1 * x1;
		long f10 = (long)x7 * x3_2 + (long)x6 * x4_2 + (long)x5 * x5;
		long g2 = (long)u2 * u0_2 + (long)u1 * u1;
		long g10 = (long)u7 * u3_2 + (long)u6 * u4_2 + (long)u5 * u5;
		long h2 = (long)s2 * (s0_2 & U32) + (long)s1 * s1;
		long h10 = (long)s7 * (s3_2 & U32) + (long)s6 * (s4_2 & U32) + (long)s5 * s5;
		c += f2 + g2 + h10 - f10;
		z2 = (int)c & M28;
		c >>>= 28;
		d += g10 + h2 - f2 + h10;
		z10 = (int)d & M28;
		d >>>= 28;
		long f3 = (long)x3 * x0_2 + (long)x2 * x1_2;
		long f11 = (long)x7 * x4_2 + (long)x6 * x5_2;
		long g3 = (long)u3 * u0_2 + (long)u2 * u1_2;
		long g11 = (long)u7 * u4_2 + (long)u6 * u5_2;
		long h3 = (long)s3 * (s0_2 & U32) + (long)s2 * (s1_2 & U32);
		long h11 = (long)s7 * (s4_2 & U32) + (long)s6 * (s5_2 & U32);
		c += f3 + g3 + h11 - f11;
		z3 = (int)c & M28;
		c >>>= 28;
		d += g11 + h3 - f3 + h11;
		z11 = (int)d & M28;
		d >>>= 28;
		long f4 = (long)x4 * x0_2 + (long)x3 * x1_2 + (long)x2 * x2;
		long f12 = (long)x7 * x5_2 + (long)x6 * x6;
		long g4 = (long)u4 * u0_2 + (long)u3 * u1_2 + (long)u2 * u2;
		long g12 = (long)u7 * u5_2 + (long)u6 * u6;
		long h4 = (long)s4 * (s0_2 & U32) + (long)s3 * (s1_2 & U32) + (long)s2 * s2;
		long h12 = (long)s7 * (s5_2 & U32) + (long)s6 * s6;
		c += f4 + g4 + h12 - f12;
		z4 = (int)c & M28;
		c >>>= 28;
		d += g12 + h4 - f4 + h12;
		z12 = (int)d & M28;
		d >>>= 28;
		long f5 = (long)x5 * x0_2 + (long)x4 * x1_2 + (long)x3 * x2_2;
		long f13 = (long)x7 * x6_2;
		long g5 = (long)u5 * u0_2 + (long)u4 * u1_2 + (long)u3 * u2_2;
		long g13 = (long)u7 * u6_2;
		long h5 = (long)s5 * (s0_2 & U32) + (long)s4 * (s1_2 & U32) + (long)s3 * (s2_2 & U32);
		long h13 = (long)s7 * (s6_2 & U32);
		c += f5 + g5 + h13 - f13;
		z5 = (int)c & M28;
		c >>>= 28;
		d += g13 + h5 - f5 + h13;
		z13 = (int)d & M28;
		d >>>= 28;
		long f6 = (long)x6 * x0_2 + (long)x5 * x1_2 + (long)x4 * x2_2 + (long)x3 * x3;
		long f14 = (long)x7 * x7;
		long g6 = (long)u6 * u0_2 + (long)u5 * u1_2 + (long)u4 * u2_2 + (long)u3 * u3;
		long g14 = (long)u7 * u7;
		long h6 = (long)s6 * (s0_2 & U32) + (long)s5 * (s1_2 & U32) + (long)s4 * (s2_2 & U32) + (long)s3 * s3;
		long h14 = (long)s7 * s7;
		c += f6 + g6 + h14 - f14;
		z6 = (int)c & M28;
		c >>>= 28;
		d += g14 + h6 - f6 + h14;
		z14 = (int)d & M28;
		d >>>= 28;
		long f7 = (long)x7 * x0_2 + (long)x6 * x1_2 + (long)x5 * x2_2 + (long)x4 * x3_2;
		long g7 = (long)u7 * u0_2 + (long)u6 * u1_2 + (long)u5 * u2_2 + (long)u4 * u3_2;
		long h7 = (long)s7 * (s0_2 & U32) + (long)s6 * (s1_2 & U32) + (long)s5 * (s2_2 & U32) + (long)s4 * (s3_2 & U32);
		c += f7 + g7;
		z7 = (int)c & M28;
		c >>>= 28;
		d += h7 - f7;
		z15 = (int)d & M28;
		d >>>= 28;
		c += d;
		c += z8;
		z8 = (int)c & M28;
		c >>>= 28;
		d += z0;
		z0 = (int)d & M28;
		d >>>= 28;
		z9 += (int)c;
		z1 += (int)d;
		z_[0] = z0;
		z_[1] = z1;
		z_[2] = z2;
		z_[3] = z3;
		z_[4] = z4;
		z_[5] = z5;
		z_[6] = z6;
		z_[7] = z7;
		z_[8] = z8;
		z_[9] = z9;
		z_[10] = z10;
		z_[11] = z11;
		z_[12] = z12;
		z_[13] = z13;
		z_[14] = z14;
		z_[15] = z15;
	}

	public static void Sqr(uint[] x, int n, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		//        assert n > 0;
		Sqr((uint[])(object)(x_), (uint[])(object)(z_));
		while (--n > 0) {
			Sqr((uint[])(object)(z_), (uint[])(object)(z_));
		}
	}

	/// <summary>
	/// Calculate a square root of u/v if one exists, otherwise a square root of -u/v, in constant time.
	/// </summary>
	/// <param name="u">the numerator.</param>
	/// <param name="v">the denominator.</param>
	/// <param name="z">the result.</param>
	/// <returns>non-zero (all bits set) if u/v is a square, zero otherwise.</returns>
	/// <remarks>If v is zero the result is zero, and u/v is reported as a square only if u is also zero.</remarks>
	public static int SqrtRatio(uint[] u, uint[] v, uint[] z) {
		int[] u_ = ((int[])(object)u);
		int[] v_ = ((int[])(object)v);
		int[] z_ = ((int[])(object)z);
		int[] uv = ((int[])(object)Create());
		int[] uv3 = ((int[])(object)Create());
		Mul((uint[])(object)(u_), (uint[])(object)(v_), (uint[])(object)(uv));
		Sqr((uint[])(object)(v_), (uint[])(object)(uv3));
		Mul((uint[])(object)(uv3), (uint[])(object)(uv), (uint[])(object)(uv3));
		int[] x = ((int[])(object)Create());
		PowPm3d4(uv3, x);
		Mul((uint[])(object)(x), (uint[])(object)(uv), (uint[])(object)(x));
		// v.x^2 is either u or -u
		int[] t = ((int[])(object)Create());
		Sqr((uint[])(object)(x), (uint[])(object)(t));
		Mul((uint[])(object)(t), (uint[])(object)(v_), (uint[])(object)(t));
		Sub((uint[])(object)(u_), (uint[])(object)(t), (uint[])(object)(t));
		Normalize((uint[])(object)(t));
		int isSquare = IsZero((uint[])(object)(t));
		Copy((uint[])(object)(x), 0, (uint[])(object)(z_), 0);
		return isSquare;
	}

	public static bool SqrtRatioVar(uint[] u, uint[] v, uint[] z) {
		int[] u_ = ((int[])(object)u);
		int[] v_ = ((int[])(object)v);
		int[] z_ = ((int[])(object)z);
		int[] u3v = ((int[])(object)Create());
		int[] u5v3 = ((int[])(object)Create());
		Sqr((uint[])(object)(u_), (uint[])(object)(u3v));
		Mul((uint[])(object)(u3v), (uint[])(object)(v_), (uint[])(object)(u3v));
		Sqr((uint[])(object)(u3v), (uint[])(object)(u5v3));
		Mul((uint[])(object)(u3v), (uint[])(object)(u_), (uint[])(object)(u3v));
		Mul((uint[])(object)(u5v3), (uint[])(object)(u_), (uint[])(object)(u5v3));
		Mul((uint[])(object)(u5v3), (uint[])(object)(v_), (uint[])(object)(u5v3));
		int[] x = ((int[])(object)Create());
		PowPm3d4(u5v3, x);
		Mul((uint[])(object)(x), (uint[])(object)(u3v), (uint[])(object)(x));
		int[] t = ((int[])(object)Create());
		Sqr((uint[])(object)(x), (uint[])(object)(t));
		Mul((uint[])(object)(t), (uint[])(object)(v_), (uint[])(object)(t));
		Sub((uint[])(object)(u_), (uint[])(object)(t), (uint[])(object)(t));
		Normalize((uint[])(object)(t));
		if (IsZeroVar((uint[])(object)(t))) {
			Copy((uint[])(object)(x), 0, (uint[])(object)(z_), 0);
			return true;
		}
		return false;
	}

	public static void Sub(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int x0 = x_[0];
		int x1 = x_[1];
		int x2 = x_[2];
		int x3 = x_[3];
		int x4 = x_[4];
		int x5 = x_[5];
		int x6 = x_[6];
		int x7 = x_[7];
		int x8 = x_[8];
		int x9 = x_[9];
		int x10 = x_[10];
		int x11 = x_[11];
		int x12 = x_[12];
		int x13 = x_[13];
		int x14 = x_[14];
		int x15 = x_[15];
		int y0 = y_[0];
		int y1 = y_[1];
		int y2 = y_[2];
		int y3 = y_[3];
		int y4 = y_[4];
		int y5 = y_[5];
		int y6 = y_[6];
		int y7 = y_[7];
		int y8 = y_[8];
		int y9 = y_[9];
		int y10 = y_[10];
		int y11 = y_[11];
		int y12 = y_[12];
		int y13 = y_[13];
		int y14 = y_[14];
		int y15 = y_[15];
		int z0 = x0 + 0x1FFFFFFE - y0;
		int z1 = x1 + 0x1FFFFFFE - y1;
		int z2 = x2 + 0x1FFFFFFE - y2;
		int z3 = x3 + 0x1FFFFFFE - y3;
		int z4 = x4 + 0x1FFFFFFE - y4;
		int z5 = x5 + 0x1FFFFFFE - y5;
		int z6 = x6 + 0x1FFFFFFE - y6;
		int z7 = x7 + 0x1FFFFFFE - y7;
		int z8 = x8 + 0x1FFFFFFC - y8;
		int z9 = x9 + 0x1FFFFFFE - y9;
		int z10 = x10 + 0x1FFFFFFE - y10;
		int z11 = x11 + 0x1FFFFFFE - y11;
		int z12 = x12 + 0x1FFFFFFE - y12;
		int z13 = x13 + 0x1FFFFFFE - y13;
		int z14 = x14 + 0x1FFFFFFE - y14;
		int z15 = x15 + 0x1FFFFFFE - y15;
		z2 += z1 >>> 28;
		z1 &= M28;
		z6 += z5 >>> 28;
		z5 &= M28;
		z10 += z9 >>> 28;
		z9 &= M28;
		z14 += z13 >>> 28;
		z13 &= M28;
		z3 += z2 >>> 28;
		z2 &= M28;
		z7 += z6 >>> 28;
		z6 &= M28;
		z11 += z10 >>> 28;
		z10 &= M28;
		z15 += z14 >>> 28;
		z14 &= M28;
		int t = z15 >>> 28;
		z15 &= M28;
		z0 += t;
		z8 += t;
		z4 += z3 >>> 28;
		z3 &= M28;
		z8 += z7 >>> 28;
		z7 &= M28;
		z12 += z11 >>> 28;
		z11 &= M28;
		z1 += z0 >>> 28;
		z0 &= M28;
		z5 += z4 >>> 28;
		z4 &= M28;
		z9 += z8 >>> 28;
		z8 &= M28;
		z13 += z12 >>> 28;
		z12 &= M28;
		z_[0] = z0;
		z_[1] = z1;
		z_[2] = z2;
		z_[3] = z3;
		z_[4] = z4;
		z_[5] = z5;
		z_[6] = z6;
		z_[7] = z7;
		z_[8] = z8;
		z_[9] = z9;
		z_[10] = z10;
		z_[11] = z11;
		z_[12] = z12;
		z_[13] = z13;
		z_[14] = z14;
		z_[15] = z15;
	}

	public static void SubOne(uint[] z) {
		int[] z_ = ((int[])(object)z);
		int[] one = ((int[])(object)Create());
		one[0] = 1;
		Sub((uint[])(object)(z_), (uint[])(object)(one), (uint[])(object)(z_));
	}

	public static void Zero(uint[] z) {
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < Size; ++i) {
			z_[i] = 0;
		}
	}
}
