namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Interleave = Org.BouncyCastle.Math.Raw.Interleave;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;

public partial class SecT239Field {
	private const long M47 = -1L >>> 17;

	private const long M60 = -1L >>> 4;

	public static void Add(long[] x, long[] y, long[] z) {
		z[0] = x[0] ^ y[0];
		z[1] = x[1] ^ y[1];
		z[2] = x[2] ^ y[2];
		z[3] = x[3] ^ y[3];
	}

	public static void AddExt(long[] xx, long[] yy, long[] zz) {
		zz[0] = xx[0] ^ yy[0];
		zz[1] = xx[1] ^ yy[1];
		zz[2] = xx[2] ^ yy[2];
		zz[3] = xx[3] ^ yy[3];
		zz[4] = xx[4] ^ yy[4];
		zz[5] = xx[5] ^ yy[5];
		zz[6] = xx[6] ^ yy[6];
		zz[7] = xx[7] ^ yy[7];
	}

	public static void AddOne(long[] x, long[] z) {
		z[0] = x[0] ^ 1L;
		z[1] = x[1];
		z[2] = x[2];
		z[3] = x[3];
	}

	private static void AddTo(long[] x, long[] z) {
		z[0] ^= x[0];
		z[1] ^= x[1];
		z[2] ^= x[2];
		z[3] ^= x[3];
	}

	public static ulong[] FromBigInteger(BigInteger x) {
		return (ulong[])(object)(((long[])(object)Nat.FromBigInteger64(239, x)));
	}

	public static void HalfTrace(long[] x, long[] z) {
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		Nat256.Copy64((ulong[])(object)(x), (ulong[])(object)(z));
		for (int i = 1; i < 239; i += 2) {
			ImplSquare(z, tt);
			Reduce(tt, z);
			ImplSquare(z, tt);
			Reduce(tt, z);
			AddTo(x, z);
		}
	}

	public static void Invert(long[] x, long[] z) {
		if (Nat256.IsZero64(x)) {
			throw new System.InvalidOperationException();
		}
		// Itoh-Tsujii inversion
		long[] t0 = ((long[])(object)Nat256.Create64());
		long[] t1 = ((long[])(object)Nat256.Create64());
		Square(x, t0);
		Multiply(t0, x, t0);
		Square(t0, t0);
		Multiply(t0, x, t0);
		SquareN(t0, 3, t1);
		Multiply(t1, t0, t1);
		Square(t1, t1);
		Multiply(t1, x, t1);
		SquareN(t1, 7, t0);
		Multiply(t0, t1, t0);
		SquareN(t0, 14, t1);
		Multiply(t1, t0, t1);
		Square(t1, t1);
		Multiply(t1, x, t1);
		SquareN(t1, 29, t0);
		Multiply(t0, t1, t0);
		Square(t0, t0);
		Multiply(t0, x, t0);
		SquareN(t0, 59, t1);
		Multiply(t1, t0, t1);
		Square(t1, t1);
		Multiply(t1, x, t1);
		SquareN(t1, 119, t0);
		Multiply(t0, t1, t0);
		Square(t0, z);
	}

	public static void Multiply(long[] x, long[] y, long[] z) {
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		ImplMultiply(x, y, tt);
		Reduce(tt, z);
	}

	public static void MultiplyAddToExt(long[] x, long[] y, long[] zz) {
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		ImplMultiply(x, y, tt);
		AddExt(zz, tt, zz);
	}

	public static void Reduce(long[] xx, long[] z) {
		long x0 = xx[0];
		long x1 = xx[1];
		long x2 = xx[2];
		long x3 = xx[3];
		long x4 = xx[4];
		long x5 = xx[5];
		long x6 = xx[6];
		long x7 = xx[7];
		x3 ^= (x7 << 17);
		x4 ^= (x7 >>> 47);
		x5 ^= (x7 << 47);
		x6 ^= (x7 >>> 17);
		x2 ^= (x6 << 17);
		x3 ^= (x6 >>> 47);
		x4 ^= (x6 << 47);
		x5 ^= (x6 >>> 17);
		x1 ^= (x5 << 17);
		x2 ^= (x5 >>> 47);
		x3 ^= (x5 << 47);
		x4 ^= (x5 >>> 17);
		x0 ^= (x4 << 17);
		x1 ^= (x4 >>> 47);
		x2 ^= (x4 << 47);
		x3 ^= (x4 >>> 17);
		long t = x3 >>> 47;
		z[0] = x0 ^ t;
		z[1] = x1;
		z[2] = x2 ^ (t << 30);
		z[3] = x3 & M47;
	}

	public static void Reduce17(ulong[] z, int zOff) {
		long[] z_ = ((long[])(object)z);
		long z3 = z_[zOff + 3];
		long t = z3 >>> 47;
		z_[zOff] ^= t;
		z_[zOff + 2] ^= (t << 30);
		z_[zOff + 3] = z3 & M47;
	}

	public static void Sqrt(long[] x, long[] z) {
		long u0;
		long u1;
		u0 = unchecked((long)(Interleave.Unshuffle(unchecked((ulong)(x[0])))));
		u1 = unchecked((long)(Interleave.Unshuffle(unchecked((ulong)(x[1])))));
		long e0 = (u0 & 0x00000000FFFFFFFFL) | (u1 << 32);
		long c0 = (u0 >>> 32) | (u1 & unchecked((long)0xFFFFFFFF00000000UL));
		u0 = unchecked((long)(Interleave.Unshuffle(unchecked((ulong)(x[2])))));
		u1 = unchecked((long)(Interleave.Unshuffle(unchecked((ulong)(x[3])))));
		long e1 = (u0 & 0x00000000FFFFFFFFL) | (u1 << 32);
		long c1 = (u0 >>> 32) | (u1 & unchecked((long)0xFFFFFFFF00000000UL));
		long c2;
		long c3;
		c3 = (c1 >>> 49);
		c2 = (c0 >>> 49) | (c1 << 15);
		c1 ^= (c0 << 15);
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		int[] shifts = new int[] { 39, 120 };
		for (int i = 0; i < shifts.Length; ++i) {
			int w = shifts[i] >>> 6;
			int s = shifts[i] & 63;
			//            assert s != 0;
			tt[w] ^= (c0 << s);
			tt[w + 1] ^= (c1 << s) | (c0 >>> -s);
			tt[w + 2] ^= (c2 << s) | (c1 >>> -s);
			tt[w + 3] ^= (c3 << s) | (c2 >>> -s);
			tt[w + 4] ^= (c3 >>> -s);
		}
		Reduce(tt, z);
		z[0] ^= e0;
		z[1] ^= e1;
	}

	public static void Square(long[] x, long[] z) {
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		ImplSquare(x, tt);
		Reduce(tt, z);
	}

	public static void SquareAddToExt(long[] x, long[] zz) {
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		ImplSquare(x, tt);
		AddExt(zz, tt, zz);
	}

	public static void SquareN(long[] x, int n, long[] z) {
		//        assert n > 0;
		long[] tt = ((long[])(object)Nat256.CreateExt64());
		ImplSquare(x, tt);
		Reduce(tt, z);
		while (--n > 0) {
			ImplSquare(z, tt);
			Reduce(tt, z);
		}
	}

	public static int Trace(long[] x) {
		// Non-zero-trace bits: 0, 81, 162
		return (int)(x[0] ^ (x[1] >>> 17) ^ (x[2] >>> 34)) & 1;
	}

	protected static void ImplCompactExt(long[] zz) {
		long z0 = zz[0];
		long z1 = zz[1];
		long z2 = zz[2];
		long z3 = zz[3];
		long z4 = zz[4];
		long z5 = zz[5];
		long z6 = zz[6];
		long z7 = zz[7];
		zz[0] = z0 ^ (z1 << 60);
		zz[1] = (z1 >>> 4) ^ (z2 << 56);
		zz[2] = (z2 >>> 8) ^ (z3 << 52);
		zz[3] = (z3 >>> 12) ^ (z4 << 48);
		zz[4] = (z4 >>> 16) ^ (z5 << 44);
		zz[5] = (z5 >>> 20) ^ (z6 << 40);
		zz[6] = (z6 >>> 24) ^ (z7 << 36);
		zz[7] = (z7 >>> 28);
	}

	protected static void ImplExpand(long[] x, long[] z) {
		long x0 = x[0];
		long x1 = x[1];
		long x2 = x[2];
		long x3 = x[3];
		z[0] = x0 & M60;
		z[1] = ((x0 >>> 60) ^ (x1 << 4)) & M60;
		z[2] = ((x1 >>> 56) ^ (x2 << 8)) & M60;
		z[3] = ((x2 >>> 52) ^ (x3 << 12));
	}

	protected static void ImplMultiply(long[] x, long[] y, long[] zz) {
		/*
		 * "Two-level seven-way recursion" as described in "Batch binary Edwards", Daniel J. Bernstein.
		 */
		long[] f = new long[4];
		long[] g = new long[4];
		ImplExpand(x, f);
		ImplExpand(y, g);
		long[] u = new long[8];
		ImplMulwAcc(u, f[0], g[0], zz, 0);
		ImplMulwAcc(u, f[1], g[1], zz, 1);
		ImplMulwAcc(u, f[2], g[2], zz, 2);
		ImplMulwAcc(u, f[3], g[3], zz, 3);
		// U *= (1 - t^n)
		for (int i = 5; i > 0; --i) {
			zz[i] ^= zz[i - 1];
		}
		ImplMulwAcc(u, f[0] ^ f[1], g[0] ^ g[1], zz, 1);
		ImplMulwAcc(u, f[2] ^ f[3], g[2] ^ g[3], zz, 3);
		// V *= (1 - t^2n)
		for (int i = 7; i > 1; --i) {
			zz[i] ^= zz[i - 2];
		}
		// Double-length recursion
		{
			long c0 = f[0] ^ f[2];
			long c1 = f[1] ^ f[3];
			long d0 = g[0] ^ g[2];
			long d1 = g[1] ^ g[3];
			ImplMulwAcc(u, c0 ^ c1, d0 ^ d1, zz, 3);
			long[] t = new long[3];
			ImplMulwAcc(u, c0, d0, t, 0);
			ImplMulwAcc(u, c1, d1, t, 1);
			long t0 = t[0];
			long t1 = t[1];
			long t2 = t[2];
			zz[2] ^= t0;
			zz[3] ^= t0 ^ t1;
			zz[4] ^= t2 ^ t1;
			zz[5] ^= t2;
		}
		ImplCompactExt(zz);
	}

	protected static void ImplMulwAcc(long[] u, long x, long y, long[] z, int zOff) {
		//        assert x >>> 60 == 0;
		//        assert y >>> 60 == 0;
		//      u[0] = 0;
		u[1] = y;
		u[2] = u[1] << 1;
		u[3] = u[2] ^ y;
		u[4] = u[2] << 1;
		u[5] = u[4] ^ y;
		u[6] = u[3] << 1;
		u[7] = u[6] ^ y;
		int j = (int)x;
		long g;
		long h = 0;
		long l = u[j & 7] ^ (u[(j >>> 3) & 7] << 3);
		int k = 54;
		do {
			j = (int)(x >>> k);
			g = u[j & 7] ^ u[(j >>> 3) & 7] << 3;
			l ^= (g << k);
			h ^= (g >>> -k);
		} while ((k -= 6) > 0);
		h ^= ((x & 0x0820820820820820L) & ((y << 4) >> 63)) >>> 5;
		//        assert h >>> 55 == 0;
		z[zOff] ^= l & M60;
		z[zOff + 1] ^= (l >>> 60) ^ (h << 4);
	}

	protected static void ImplSquare(long[] x, long[] zz) {
		Interleave.Expand64To128((ulong[])(object)(x), 0, 4, (ulong[])(object)(zz), 0);
	}
}
