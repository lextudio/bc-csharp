namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Interleave = Org.BouncyCastle.Math.Raw.Interleave;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat128 = Org.BouncyCastle.Math.Raw.Nat128;

public partial class SecT113Field {
	private const long M49 = -1L >>> 15;

	private const long M57 = -1L >>> 7;

	public static void Add(long[] x, long[] y, long[] z) {
		z[0] = x[0] ^ y[0];
		z[1] = x[1] ^ y[1];
	}

	public static void AddExt(long[] xx, long[] yy, long[] zz) {
		zz[0] = xx[0] ^ yy[0];
		zz[1] = xx[1] ^ yy[1];
		zz[2] = xx[2] ^ yy[2];
		zz[3] = xx[3] ^ yy[3];
	}

	public static void AddOne(long[] x, long[] z) {
		z[0] = x[0] ^ 1L;
		z[1] = x[1];
	}

	private static void AddTo(long[] x, long[] z) {
		z[0] ^= x[0];
		z[1] ^= x[1];
	}

	public static ulong[] FromBigInteger(BigInteger x) {
		return (ulong[])(object)(((long[])(object)Nat.FromBigInteger64(113, x)));
	}

	public static void HalfTrace(long[] x, long[] z) {
		long[] tt = ((long[])(object)Nat128.CreateExt64());
		Nat128.Copy64((ulong[])(object)(x), (ulong[])(object)(z));
		for (int i = 1; i < 113; i += 2) {
			ImplSquare(z, tt);
			Reduce(tt, z);
			ImplSquare(z, tt);
			Reduce(tt, z);
			AddTo(x, z);
		}
	}

	public static void Invert(long[] x, long[] z) {
		if (Nat128.IsZero64(x)) {
			throw new System.InvalidOperationException();
		}
		// Itoh-Tsujii inversion
		long[] t0 = ((long[])(object)Nat128.Create64());
		long[] t1 = ((long[])(object)Nat128.Create64());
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
		SquareN(t1, 28, t0);
		Multiply(t0, t1, t0);
		SquareN(t0, 56, t1);
		Multiply(t1, t0, t1);
		Square(t1, z);
	}

	public static void Multiply(long[] x, long[] y, long[] z) {
		long[] tt = new long[8];
		ImplMultiply(x, y, tt);
		Reduce(tt, z);
	}

	public static void MultiplyAddToExt(long[] x, long[] y, long[] zz) {
		long[] tt = new long[8];
		ImplMultiply(x, y, tt);
		AddExt(zz, tt, zz);
	}

	public static void Reduce(long[] xx, long[] z) {
		long x0 = xx[0];
		long x1 = xx[1];
		long x2 = xx[2];
		long x3 = xx[3];
		x1 ^= (x3 << 15) ^ (x3 << 24);
		x2 ^= (x3 >>> 49) ^ (x3 >>> 40);
		x0 ^= (x2 << 15) ^ (x2 << 24);
		x1 ^= (x2 >>> 49) ^ (x2 >>> 40);
		long t = x1 >>> 49;
		z[0] = x0 ^ t ^ (t << 9);
		z[1] = x1 & M49;
	}

	public static void Reduce15(ulong[] z, int zOff) {
		long[] z_ = ((long[])(object)z);
		long z1 = z_[zOff + 1];
		long t = z1 >>> 49;
		z_[zOff] ^= t ^ (t << 9);
		z_[zOff + 1] = z1 & M49;
	}

	public static void Sqrt(long[] x, long[] z) {
		long u0 = unchecked((long)(Interleave.Unshuffle(unchecked((ulong)(x[0])))));
		long u1 = unchecked((long)(Interleave.Unshuffle(unchecked((ulong)(x[1])))));
		long e0 = (u0 & 0x00000000FFFFFFFFL) | (u1 << 32);
		long c0 = (u0 >>> 32) | (u1 & unchecked((long)0xFFFFFFFF00000000UL));
		z[0] = e0 ^ (c0 << 57) ^ (c0 << 5);
		z[1] = (c0 >>> 7) ^ (c0 >>> 59);
	}

	public static void Square(long[] x, long[] z) {
		long[] tt = ((long[])(object)Nat128.CreateExt64());
		ImplSquare(x, tt);
		Reduce(tt, z);
	}

	public static void SquareAddToExt(long[] x, long[] zz) {
		long[] tt = ((long[])(object)Nat128.CreateExt64());
		ImplSquare(x, tt);
		AddExt(zz, tt, zz);
	}

	public static void SquareN(long[] x, int n, long[] z) {
		//        assert n > 0;
		long[] tt = ((long[])(object)Nat128.CreateExt64());
		ImplSquare(x, tt);
		Reduce(tt, z);
		while (--n > 0) {
			ImplSquare(z, tt);
			Reduce(tt, z);
		}
	}

	public static int Trace(long[] x) {
		// Non-zero-trace bits: 0
		return (int)x[0] & 1;
	}

	protected static void ImplMultiply(long[] x, long[] y, long[] zz) {
		/*
		 * "Three-way recursion" as described in "Batch binary Edwards", Daniel J. Bernstein.
		 */
		long f0 = x[0];
		long f1 = x[1];
		f1 = ((f0 >>> 57) ^ (f1 << 7)) & M57;
		f0 &= M57;
		long g0 = y[0];
		long g1 = y[1];
		g1 = ((g0 >>> 57) ^ (g1 << 7)) & M57;
		g0 &= M57;
		long[] u = zz;
		long[] H = new long[6];
		ImplMulw(u, f0, g0, H, 0);
		// H(0)       57/56 bits
		ImplMulw(u, f1, g1, H, 2);
		// H(INF)     57/54 bits
		ImplMulw(u, f0 ^ f1, g0 ^ g1, H, 4);
		// H(1)       57/56 bits
		long r = H[1] ^ H[2];
		long z0 = H[0];
		long z3 = H[3];
		long z1 = H[4] ^ z0 ^ r;
		long z2 = H[5] ^ z3 ^ r;
		zz[0] = z0 ^ (z1 << 57);
		zz[1] = (z1 >>> 7) ^ (z2 << 50);
		zz[2] = (z2 >>> 14) ^ (z3 << 43);
		zz[3] = (z3 >>> 21);
	}

	protected static void ImplMulw(long[] u, long x, long y, long[] z, int zOff) {
		//        assert x >>> 57 == 0;
		//        assert y >>> 57 == 0;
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
		long l = u[j & 7];
		int k = 48;
		do {
			j = (int)(x >>> k);
			g = u[j & 7] ^ u[(j >>> 3) & 7] << 3 ^ u[(j >>> 6) & 7] << 6;
			l ^= (g << k);
			h ^= (g >>> -k);
		} while ((k -= 9) > 0);
		h ^= ((x & 0x0100804020100800L) & ((y << 7) >> 63)) >>> 8;
		//        assert h >>> 49 == 0;
		z[zOff] = l & M57;
		z[zOff + 1] = (l >>> 57) ^ (h << 7);
	}

	protected static void ImplSquare(long[] x, long[] zz) {
		Interleave.Expand64To128((ulong[])(object)(x), 0, 2, (ulong[])(object)(zz), 0);
	}
}
