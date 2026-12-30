namespace Org.BouncyCastle.Math.Raw;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public abstract partial class Nat256 {
	private const long M = 0xFFFFFFFFL;

	public static uint Add(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		c += (x_[0] & M) + (y_[0] & M);
		z_[0] = (int)c;
		c >>>= 32;
		c += (x_[1] & M) + (y_[1] & M);
		z_[1] = (int)c;
		c >>>= 32;
		c += (x_[2] & M) + (y_[2] & M);
		z_[2] = (int)c;
		c >>>= 32;
		c += (x_[3] & M) + (y_[3] & M);
		z_[3] = (int)c;
		c >>>= 32;
		c += (x_[4] & M) + (y_[4] & M);
		z_[4] = (int)c;
		c >>>= 32;
		c += (x_[5] & M) + (y_[5] & M);
		z_[5] = (int)c;
		c >>>= 32;
		c += (x_[6] & M) + (y_[6] & M);
		z_[6] = (int)c;
		c >>>= 32;
		c += (x_[7] & M) + (y_[7] & M);
		z_[7] = (int)c;
		c >>>= 32;
		return unchecked((uint)((int)c));
	}

	public static uint Add(uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		c += (x_[xOff + 0] & M) + (y_[yOff + 0] & M);
		z_[zOff + 0] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 1] & M) + (y_[yOff + 1] & M);
		z_[zOff + 1] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 2] & M) + (y_[yOff + 2] & M);
		z_[zOff + 2] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 3] & M) + (y_[yOff + 3] & M);
		z_[zOff + 3] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 4] & M) + (y_[yOff + 4] & M);
		z_[zOff + 4] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 5] & M) + (y_[yOff + 5] & M);
		z_[zOff + 5] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 6] & M) + (y_[yOff + 6] & M);
		z_[zOff + 6] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 7] & M) + (y_[yOff + 7] & M);
		z_[zOff + 7] = (int)c;
		c >>>= 32;
		return unchecked((uint)((int)c));
	}

	public static uint AddBothTo(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		c += (x_[0] & M) + (y_[0] & M) + (z_[0] & M);
		z_[0] = (int)c;
		c >>>= 32;
		c += (x_[1] & M) + (y_[1] & M) + (z_[1] & M);
		z_[1] = (int)c;
		c >>>= 32;
		c += (x_[2] & M) + (y_[2] & M) + (z_[2] & M);
		z_[2] = (int)c;
		c >>>= 32;
		c += (x_[3] & M) + (y_[3] & M) + (z_[3] & M);
		z_[3] = (int)c;
		c >>>= 32;
		c += (x_[4] & M) + (y_[4] & M) + (z_[4] & M);
		z_[4] = (int)c;
		c >>>= 32;
		c += (x_[5] & M) + (y_[5] & M) + (z_[5] & M);
		z_[5] = (int)c;
		c >>>= 32;
		c += (x_[6] & M) + (y_[6] & M) + (z_[6] & M);
		z_[6] = (int)c;
		c >>>= 32;
		c += (x_[7] & M) + (y_[7] & M) + (z_[7] & M);
		z_[7] = (int)c;
		c >>>= 32;
		return unchecked((uint)((int)c));
	}

	public static uint AddBothTo(uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		c += (x_[xOff + 0] & M) + (y_[yOff + 0] & M) + (z_[zOff + 0] & M);
		z_[zOff + 0] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 1] & M) + (y_[yOff + 1] & M) + (z_[zOff + 1] & M);
		z_[zOff + 1] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 2] & M) + (y_[yOff + 2] & M) + (z_[zOff + 2] & M);
		z_[zOff + 2] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 3] & M) + (y_[yOff + 3] & M) + (z_[zOff + 3] & M);
		z_[zOff + 3] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 4] & M) + (y_[yOff + 4] & M) + (z_[zOff + 4] & M);
		z_[zOff + 4] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 5] & M) + (y_[yOff + 5] & M) + (z_[zOff + 5] & M);
		z_[zOff + 5] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 6] & M) + (y_[yOff + 6] & M) + (z_[zOff + 6] & M);
		z_[zOff + 6] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 7] & M) + (y_[yOff + 7] & M) + (z_[zOff + 7] & M);
		z_[zOff + 7] = (int)c;
		c >>>= 32;
		return unchecked((uint)((int)c));
	}

	public static int AddTo(int[] x, int[] z) {
		long c = 0;
		c += (x[0] & M) + (z[0] & M);
		z[0] = (int)c;
		c >>>= 32;
		c += (x[1] & M) + (z[1] & M);
		z[1] = (int)c;
		c >>>= 32;
		c += (x[2] & M) + (z[2] & M);
		z[2] = (int)c;
		c >>>= 32;
		c += (x[3] & M) + (z[3] & M);
		z[3] = (int)c;
		c >>>= 32;
		c += (x[4] & M) + (z[4] & M);
		z[4] = (int)c;
		c >>>= 32;
		c += (x[5] & M) + (z[5] & M);
		z[5] = (int)c;
		c >>>= 32;
		c += (x[6] & M) + (z[6] & M);
		z[6] = (int)c;
		c >>>= 32;
		c += (x[7] & M) + (z[7] & M);
		z[7] = (int)c;
		c >>>= 32;
		return (int)c;
	}

	public static uint AddTo(uint[] x, uint[] z, uint cIn) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int cIn_ = unchecked((int)(cIn));
		long c = cIn_ & M;
		c += (x_[0] & M) + (z_[0] & M);
		z_[0] = (int)c;
		c >>>= 32;
		c += (x_[1] & M) + (z_[1] & M);
		z_[1] = (int)c;
		c >>>= 32;
		c += (x_[2] & M) + (z_[2] & M);
		z_[2] = (int)c;
		c >>>= 32;
		c += (x_[3] & M) + (z_[3] & M);
		z_[3] = (int)c;
		c >>>= 32;
		c += (x_[4] & M) + (z_[4] & M);
		z_[4] = (int)c;
		c >>>= 32;
		c += (x_[5] & M) + (z_[5] & M);
		z_[5] = (int)c;
		c >>>= 32;
		c += (x_[6] & M) + (z_[6] & M);
		z_[6] = (int)c;
		c >>>= 32;
		c += (x_[7] & M) + (z_[7] & M);
		z_[7] = (int)c;
		c >>>= 32;
		return unchecked((uint)((int)c));
	}

	public static uint AddTo(uint[] x, int xOff, uint[] z, int zOff, uint cIn) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int cIn_ = unchecked((int)(cIn));
		long c = cIn_ & M;
		c += (x_[xOff + 0] & M) + (z_[zOff + 0] & M);
		z_[zOff + 0] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 1] & M) + (z_[zOff + 1] & M);
		z_[zOff + 1] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 2] & M) + (z_[zOff + 2] & M);
		z_[zOff + 2] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 3] & M) + (z_[zOff + 3] & M);
		z_[zOff + 3] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 4] & M) + (z_[zOff + 4] & M);
		z_[zOff + 4] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 5] & M) + (z_[zOff + 5] & M);
		z_[zOff + 5] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 6] & M) + (z_[zOff + 6] & M);
		z_[zOff + 6] = (int)c;
		c >>>= 32;
		c += (x_[xOff + 7] & M) + (z_[zOff + 7] & M);
		z_[zOff + 7] = (int)c;
		c >>>= 32;
		return unchecked((uint)((int)c));
	}

	public static uint AddToEachOther(uint[] u, int uOff, uint[] v, int vOff) {
		int[] u_ = ((int[])(object)u);
		int[] v_ = ((int[])(object)v);
		long c = 0;
		c += (u_[uOff + 0] & M) + (v_[vOff + 0] & M);
		u_[uOff + 0] = (int)c;
		v_[vOff + 0] = (int)c;
		c >>>= 32;
		c += (u_[uOff + 1] & M) + (v_[vOff + 1] & M);
		u_[uOff + 1] = (int)c;
		v_[vOff + 1] = (int)c;
		c >>>= 32;
		c += (u_[uOff + 2] & M) + (v_[vOff + 2] & M);
		u_[uOff + 2] = (int)c;
		v_[vOff + 2] = (int)c;
		c >>>= 32;
		c += (u_[uOff + 3] & M) + (v_[vOff + 3] & M);
		u_[uOff + 3] = (int)c;
		v_[vOff + 3] = (int)c;
		c >>>= 32;
		c += (u_[uOff + 4] & M) + (v_[vOff + 4] & M);
		u_[uOff + 4] = (int)c;
		v_[vOff + 4] = (int)c;
		c >>>= 32;
		c += (u_[uOff + 5] & M) + (v_[vOff + 5] & M);
		u_[uOff + 5] = (int)c;
		v_[vOff + 5] = (int)c;
		c >>>= 32;
		c += (u_[uOff + 6] & M) + (v_[vOff + 6] & M);
		u_[uOff + 6] = (int)c;
		v_[vOff + 6] = (int)c;
		c >>>= 32;
		c += (u_[uOff + 7] & M) + (v_[vOff + 7] & M);
		u_[uOff + 7] = (int)c;
		v_[vOff + 7] = (int)c;
		c >>>= 32;
		return unchecked((uint)((int)c));
	}

	public static void Copy(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		z_[0] = x_[0];
		z_[1] = x_[1];
		z_[2] = x_[2];
		z_[3] = x_[3];
		z_[4] = x_[4];
		z_[5] = x_[5];
		z_[6] = x_[6];
		z_[7] = x_[7];
	}

	public static void Copy(uint[] x, int xOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		z_[zOff + 0] = x_[xOff + 0];
		z_[zOff + 1] = x_[xOff + 1];
		z_[zOff + 2] = x_[xOff + 2];
		z_[zOff + 3] = x_[xOff + 3];
		z_[zOff + 4] = x_[xOff + 4];
		z_[zOff + 5] = x_[xOff + 5];
		z_[zOff + 6] = x_[xOff + 6];
		z_[zOff + 7] = x_[xOff + 7];
	}

	public static void Copy64(ulong[] x, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		z_[0] = x_[0];
		z_[1] = x_[1];
		z_[2] = x_[2];
		z_[3] = x_[3];
	}

	public static void Copy64(ulong[] x, int xOff, ulong[] z, int zOff) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		z_[zOff + 0] = x_[xOff + 0];
		z_[zOff + 1] = x_[xOff + 1];
		z_[zOff + 2] = x_[xOff + 2];
		z_[zOff + 3] = x_[xOff + 3];
	}

	public static uint[] Create() {
		return (uint[])(object)(new int[8]);
	}

	public static ulong[] Create64() {
		return (ulong[])(object)(new long[4]);
	}

	public static uint[] CreateExt() {
		return (uint[])(object)(new int[16]);
	}

	public static ulong[] CreateExt64() {
		return (ulong[])(object)(new long[8]);
	}

	public static bool Diff(uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		bool pos = Gte((uint[])(object)(x_), xOff, (uint[])(object)(y_), yOff);
		if (pos) {
			Sub((uint[])(object)(x_), xOff, (uint[])(object)(y_), yOff, (uint[])(object)(z_), zOff);
		}
		else {
			Sub((uint[])(object)(y_), yOff, (uint[])(object)(x_), xOff, (uint[])(object)(z_), zOff);
		}
		return pos;
	}

	public static bool Eq(uint[] x, uint[] y) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		for (int i = 7; i >= 0; --i) {
			if (x_[i] != y_[i]) {
				return false;
			}
		}
		return true;
	}

	public static bool Eq64(ulong[] x, ulong[] y) {
		long[] x_ = ((long[])(object)x);
		long[] y_ = ((long[])(object)y);
		for (int i = 3; i >= 0; --i) {
			if (x_[i] != y_[i]) {
				return false;
			}
		}
		return true;
	}

	public static int[] FromBigInteger(BigInteger x) {
		if (x.Signum() < 0 || x.BitLength() > 256) {
			throw new System.ArgumentException();
		}
		int[] z = ((int[])(object)Create());
		// NOTE: Use a fixed number of loop iterations
		for (int i = 0; i < 8; ++i) {
			z[i] = x.IntValue();
			x = x.ShiftRight(32);
		}
		return z;
	}

	public static long[] FromBigInteger64(BigInteger x) {
		if (x.Signum() < 0 || x.BitLength() > 256) {
			throw new System.ArgumentException();
		}
		long[] z = ((long[])(object)Create64());
		// NOTE: Use a fixed number of loop iterations
		for (int i = 0; i < 4; ++i) {
			z[i] = x.LongValue();
			x = x.ShiftRight(64);
		}
		return z;
	}

	public static uint GetBit(uint[] x, int bit) {
		int[] x_ = ((int[])(object)x);
		if (bit == 0) {
			return unchecked((uint)(x_[0] & 1));
		}
		if ((bit & 255) != bit) {
			return unchecked((uint)(0));
		}
		int w = bit >>> 5;
		int b = bit & 31;
		return unchecked((uint)((x_[w] >>> b) & 1));
	}

	public static bool Gte(uint[] x, uint[] y) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		for (int i = 7; i >= 0; --i) {
			int x_i = x_[i] + Integer.MIN_VALUE;
			int y_i = y_[i] + Integer.MIN_VALUE;
			if (x_i < y_i) {
				return false;
			}
			if (x_i > y_i) {
				return true;
			}
		}
		return true;
	}

	public static bool Gte(uint[] x, int xOff, uint[] y, int yOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		for (int i = 7; i >= 0; --i) {
			int x_i = x_[xOff + i] + Integer.MIN_VALUE;
			int y_i = y_[yOff + i] + Integer.MIN_VALUE;
			if (x_i < y_i) {
				return false;
			}
			if (x_i > y_i) {
				return true;
			}
		}
		return true;
	}

	public static bool IsOne(uint[] x) {
		int[] x_ = ((int[])(object)x);
		if (x_[0] != 1) {
			return false;
		}
		for (int i = 1; i < 8; ++i) {
			if (x_[i] != 0) {
				return false;
			}
		}
		return true;
	}

	public static bool IsOne64(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		if (x_[0] != 1L) {
			return false;
		}
		for (int i = 1; i < 4; ++i) {
			if (x_[i] != 0L) {
				return false;
			}
		}
		return true;
	}

	public static bool IsZero(int[] x) {
		for (int i = 0; i < 8; ++i) {
			if (x[i] != 0) {
				return false;
			}
		}
		return true;
	}

	public static bool IsZero64(long[] x) {
		for (int i = 0; i < 4; ++i) {
			if (x[i] != 0L) {
				return false;
			}
		}
		return true;
	}

	public static void Mul(uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		long y_0 = y_[0] & M;
		long y_1 = y_[1] & M;
		long y_2 = y_[2] & M;
		long y_3 = y_[3] & M;
		long y_4 = y_[4] & M;
		long y_5 = y_[5] & M;
		long y_6 = y_[6] & M;
		long y_7 = y_[7] & M;
		{
			long c = 0;
			long x_0 = x_[0] & M;
			c += x_0 * y_0;
			zz_[0] = (int)c;
			c >>>= 32;
			c += x_0 * y_1;
			zz_[1] = (int)c;
			c >>>= 32;
			c += x_0 * y_2;
			zz_[2] = (int)c;
			c >>>= 32;
			c += x_0 * y_3;
			zz_[3] = (int)c;
			c >>>= 32;
			c += x_0 * y_4;
			zz_[4] = (int)c;
			c >>>= 32;
			c += x_0 * y_5;
			zz_[5] = (int)c;
			c >>>= 32;
			c += x_0 * y_6;
			zz_[6] = (int)c;
			c >>>= 32;
			c += x_0 * y_7;
			zz_[7] = (int)c;
			c >>>= 32;
			zz_[8] = (int)c;
		}
		for (int i = 1; i < 8; ++i) {
			long c = 0;
			long x_i = x_[i] & M;
			c += x_i * y_0 + (zz_[i + 0] & M);
			zz_[i + 0] = (int)c;
			c >>>= 32;
			c += x_i * y_1 + (zz_[i + 1] & M);
			zz_[i + 1] = (int)c;
			c >>>= 32;
			c += x_i * y_2 + (zz_[i + 2] & M);
			zz_[i + 2] = (int)c;
			c >>>= 32;
			c += x_i * y_3 + (zz_[i + 3] & M);
			zz_[i + 3] = (int)c;
			c >>>= 32;
			c += x_i * y_4 + (zz_[i + 4] & M);
			zz_[i + 4] = (int)c;
			c >>>= 32;
			c += x_i * y_5 + (zz_[i + 5] & M);
			zz_[i + 5] = (int)c;
			c >>>= 32;
			c += x_i * y_6 + (zz_[i + 6] & M);
			zz_[i + 6] = (int)c;
			c >>>= 32;
			c += x_i * y_7 + (zz_[i + 7] & M);
			zz_[i + 7] = (int)c;
			c >>>= 32;
			zz_[i + 8] = (int)c;
		}
	}

	public static void Mul(uint[] x, int xOff, uint[] y, int yOff, uint[] zz, int zzOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		long y_0 = y_[yOff + 0] & M;
		long y_1 = y_[yOff + 1] & M;
		long y_2 = y_[yOff + 2] & M;
		long y_3 = y_[yOff + 3] & M;
		long y_4 = y_[yOff + 4] & M;
		long y_5 = y_[yOff + 5] & M;
		long y_6 = y_[yOff + 6] & M;
		long y_7 = y_[yOff + 7] & M;
		{
			long c = 0;
			long x_0 = x_[xOff + 0] & M;
			c += x_0 * y_0;
			zz_[zzOff + 0] = (int)c;
			c >>>= 32;
			c += x_0 * y_1;
			zz_[zzOff + 1] = (int)c;
			c >>>= 32;
			c += x_0 * y_2;
			zz_[zzOff + 2] = (int)c;
			c >>>= 32;
			c += x_0 * y_3;
			zz_[zzOff + 3] = (int)c;
			c >>>= 32;
			c += x_0 * y_4;
			zz_[zzOff + 4] = (int)c;
			c >>>= 32;
			c += x_0 * y_5;
			zz_[zzOff + 5] = (int)c;
			c >>>= 32;
			c += x_0 * y_6;
			zz_[zzOff + 6] = (int)c;
			c >>>= 32;
			c += x_0 * y_7;
			zz_[zzOff + 7] = (int)c;
			c >>>= 32;
			zz_[zzOff + 8] = (int)c;
		}
		for (int i = 1; i < 8; ++i) {
			++zzOff;
			long c = 0;
			long x_i = x_[xOff + i] & M;
			c += x_i * y_0 + (zz_[zzOff + 0] & M);
			zz_[zzOff + 0] = (int)c;
			c >>>= 32;
			c += x_i * y_1 + (zz_[zzOff + 1] & M);
			zz_[zzOff + 1] = (int)c;
			c >>>= 32;
			c += x_i * y_2 + (zz_[zzOff + 2] & M);
			zz_[zzOff + 2] = (int)c;
			c >>>= 32;
			c += x_i * y_3 + (zz_[zzOff + 3] & M);
			zz_[zzOff + 3] = (int)c;
			c >>>= 32;
			c += x_i * y_4 + (zz_[zzOff + 4] & M);
			zz_[zzOff + 4] = (int)c;
			c >>>= 32;
			c += x_i * y_5 + (zz_[zzOff + 5] & M);
			zz_[zzOff + 5] = (int)c;
			c >>>= 32;
			c += x_i * y_6 + (zz_[zzOff + 6] & M);
			zz_[zzOff + 6] = (int)c;
			c >>>= 32;
			c += x_i * y_7 + (zz_[zzOff + 7] & M);
			zz_[zzOff + 7] = (int)c;
			c >>>= 32;
			zz_[zzOff + 8] = (int)c;
		}
	}

	public static void Mul128(uint[] x, uint[] y128, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y128_ = ((int[])(object)y128);
		int[] zz_ = ((int[])(object)zz);
		long x_0 = x_[0] & M;
		long x_1 = x_[1] & M;
		long x_2 = x_[2] & M;
		long x_3 = x_[3] & M;
		long x_4 = x_[4] & M;
		long x_5 = x_[5] & M;
		long x_6 = x_[6] & M;
		long x_7 = x_[7] & M;
		{
			long c = 0;
			long y_0 = y128_[0] & M;
			c += y_0 * x_0;
			zz_[0] = (int)c;
			c >>>= 32;
			c += y_0 * x_1;
			zz_[1] = (int)c;
			c >>>= 32;
			c += y_0 * x_2;
			zz_[2] = (int)c;
			c >>>= 32;
			c += y_0 * x_3;
			zz_[3] = (int)c;
			c >>>= 32;
			c += y_0 * x_4;
			zz_[4] = (int)c;
			c >>>= 32;
			c += y_0 * x_5;
			zz_[5] = (int)c;
			c >>>= 32;
			c += y_0 * x_6;
			zz_[6] = (int)c;
			c >>>= 32;
			c += y_0 * x_7;
			zz_[7] = (int)c;
			c >>>= 32;
			zz_[8] = (int)c;
		}
		for (int i = 1; i < 4; ++i) {
			long c = 0;
			long y_i = y128_[i] & M;
			c += y_i * x_0 + (zz_[i + 0] & M);
			zz_[i + 0] = (int)c;
			c >>>= 32;
			c += y_i * x_1 + (zz_[i + 1] & M);
			zz_[i + 1] = (int)c;
			c >>>= 32;
			c += y_i * x_2 + (zz_[i + 2] & M);
			zz_[i + 2] = (int)c;
			c >>>= 32;
			c += y_i * x_3 + (zz_[i + 3] & M);
			zz_[i + 3] = (int)c;
			c >>>= 32;
			c += y_i * x_4 + (zz_[i + 4] & M);
			zz_[i + 4] = (int)c;
			c >>>= 32;
			c += y_i * x_5 + (zz_[i + 5] & M);
			zz_[i + 5] = (int)c;
			c >>>= 32;
			c += y_i * x_6 + (zz_[i + 6] & M);
			zz_[i + 6] = (int)c;
			c >>>= 32;
			c += y_i * x_7 + (zz_[i + 7] & M);
			zz_[i + 7] = (int)c;
			c >>>= 32;
			zz_[i + 8] = (int)c;
		}
	}

	public static uint MulAddTo(uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		long y_0 = y_[0] & M;
		long y_1 = y_[1] & M;
		long y_2 = y_[2] & M;
		long y_3 = y_[3] & M;
		long y_4 = y_[4] & M;
		long y_5 = y_[5] & M;
		long y_6 = y_[6] & M;
		long y_7 = y_[7] & M;
		long zc = 0;
		for (int i = 0; i < 8; ++i) {
			long c = 0;
			long x_i = x_[i] & M;
			c += x_i * y_0 + (zz_[i + 0] & M);
			zz_[i + 0] = (int)c;
			c >>>= 32;
			c += x_i * y_1 + (zz_[i + 1] & M);
			zz_[i + 1] = (int)c;
			c >>>= 32;
			c += x_i * y_2 + (zz_[i + 2] & M);
			zz_[i + 2] = (int)c;
			c >>>= 32;
			c += x_i * y_3 + (zz_[i + 3] & M);
			zz_[i + 3] = (int)c;
			c >>>= 32;
			c += x_i * y_4 + (zz_[i + 4] & M);
			zz_[i + 4] = (int)c;
			c >>>= 32;
			c += x_i * y_5 + (zz_[i + 5] & M);
			zz_[i + 5] = (int)c;
			c >>>= 32;
			c += x_i * y_6 + (zz_[i + 6] & M);
			zz_[i + 6] = (int)c;
			c >>>= 32;
			c += x_i * y_7 + (zz_[i + 7] & M);
			zz_[i + 7] = (int)c;
			c >>>= 32;
			zc += c + (zz_[i + 8] & M);
			zz_[i + 8] = (int)zc;
			zc >>>= 32;
		}
		return unchecked((uint)((int)zc));
	}

	public static uint MulAddTo(uint[] x, int xOff, uint[] y, int yOff, uint[] zz, int zzOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		long y_0 = y_[yOff + 0] & M;
		long y_1 = y_[yOff + 1] & M;
		long y_2 = y_[yOff + 2] & M;
		long y_3 = y_[yOff + 3] & M;
		long y_4 = y_[yOff + 4] & M;
		long y_5 = y_[yOff + 5] & M;
		long y_6 = y_[yOff + 6] & M;
		long y_7 = y_[yOff + 7] & M;
		long zc = 0;
		for (int i = 0; i < 8; ++i) {
			long c = 0;
			long x_i = x_[xOff + i] & M;
			c += x_i * y_0 + (zz_[zzOff + 0] & M);
			zz_[zzOff + 0] = (int)c;
			c >>>= 32;
			c += x_i * y_1 + (zz_[zzOff + 1] & M);
			zz_[zzOff + 1] = (int)c;
			c >>>= 32;
			c += x_i * y_2 + (zz_[zzOff + 2] & M);
			zz_[zzOff + 2] = (int)c;
			c >>>= 32;
			c += x_i * y_3 + (zz_[zzOff + 3] & M);
			zz_[zzOff + 3] = (int)c;
			c >>>= 32;
			c += x_i * y_4 + (zz_[zzOff + 4] & M);
			zz_[zzOff + 4] = (int)c;
			c >>>= 32;
			c += x_i * y_5 + (zz_[zzOff + 5] & M);
			zz_[zzOff + 5] = (int)c;
			c >>>= 32;
			c += x_i * y_6 + (zz_[zzOff + 6] & M);
			zz_[zzOff + 6] = (int)c;
			c >>>= 32;
			c += x_i * y_7 + (zz_[zzOff + 7] & M);
			zz_[zzOff + 7] = (int)c;
			c >>>= 32;
			zc += c + (zz_[zzOff + 8] & M);
			zz_[zzOff + 8] = (int)zc;
			zc >>>= 32;
			++zzOff;
		}
		return unchecked((uint)((int)zc));
	}

	public static ulong Mul33Add(uint w, uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int w_ = unchecked((int)(w));
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		// assert w >>> 31 == 0;
		long c = 0;
		long wVal = w_ & M;
		long x0 = x_[xOff + 0] & M;
		c += wVal * x0 + (y_[yOff + 0] & M);
		z_[zOff + 0] = (int)c;
		c >>>= 32;
		long x1 = x_[xOff + 1] & M;
		c += wVal * x1 + x0 + (y_[yOff + 1] & M);
		z_[zOff + 1] = (int)c;
		c >>>= 32;
		long x2 = x_[xOff + 2] & M;
		c += wVal * x2 + x1 + (y_[yOff + 2] & M);
		z_[zOff + 2] = (int)c;
		c >>>= 32;
		long x3 = x_[xOff + 3] & M;
		c += wVal * x3 + x2 + (y_[yOff + 3] & M);
		z_[zOff + 3] = (int)c;
		c >>>= 32;
		long x4 = x_[xOff + 4] & M;
		c += wVal * x4 + x3 + (y_[yOff + 4] & M);
		z_[zOff + 4] = (int)c;
		c >>>= 32;
		long x5 = x_[xOff + 5] & M;
		c += wVal * x5 + x4 + (y_[yOff + 5] & M);
		z_[zOff + 5] = (int)c;
		c >>>= 32;
		long x6 = x_[xOff + 6] & M;
		c += wVal * x6 + x5 + (y_[yOff + 6] & M);
		z_[zOff + 6] = (int)c;
		c >>>= 32;
		long x7 = x_[xOff + 7] & M;
		c += wVal * x7 + x6 + (y_[yOff + 7] & M);
		z_[zOff + 7] = (int)c;
		c >>>= 32;
		c += x7;
		return unchecked((ulong)(c));
	}

	public static uint MulByWord(uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long c = 0;
		long xVal = x_ & M;
		c += xVal * (z_[0] & M);
		z_[0] = (int)c;
		c >>>= 32;
		c += xVal * (z_[1] & M);
		z_[1] = (int)c;
		c >>>= 32;
		c += xVal * (z_[2] & M);
		z_[2] = (int)c;
		c >>>= 32;
		c += xVal * (z_[3] & M);
		z_[3] = (int)c;
		c >>>= 32;
		c += xVal * (z_[4] & M);
		z_[4] = (int)c;
		c >>>= 32;
		c += xVal * (z_[5] & M);
		z_[5] = (int)c;
		c >>>= 32;
		c += xVal * (z_[6] & M);
		z_[6] = (int)c;
		c >>>= 32;
		c += xVal * (z_[7] & M);
		z_[7] = (int)c;
		c >>>= 32;
		return unchecked((uint)((int)c));
	}

	public static uint MulByWordAddTo(uint x, uint[] y, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		long xVal = x_ & M;
		c += xVal * (z_[0] & M) + (y_[0] & M);
		z_[0] = (int)c;
		c >>>= 32;
		c += xVal * (z_[1] & M) + (y_[1] & M);
		z_[1] = (int)c;
		c >>>= 32;
		c += xVal * (z_[2] & M) + (y_[2] & M);
		z_[2] = (int)c;
		c >>>= 32;
		c += xVal * (z_[3] & M) + (y_[3] & M);
		z_[3] = (int)c;
		c >>>= 32;
		c += xVal * (z_[4] & M) + (y_[4] & M);
		z_[4] = (int)c;
		c >>>= 32;
		c += xVal * (z_[5] & M) + (y_[5] & M);
		z_[5] = (int)c;
		c >>>= 32;
		c += xVal * (z_[6] & M) + (y_[6] & M);
		z_[6] = (int)c;
		c >>>= 32;
		c += xVal * (z_[7] & M) + (y_[7] & M);
		z_[7] = (int)c;
		c >>>= 32;
		return unchecked((uint)((int)c));
	}

	public static uint MulWordAddTo(uint x, uint[] y, int yOff, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		long xVal = x_ & M;
		c += xVal * (y_[yOff + 0] & M) + (z_[zOff + 0] & M);
		z_[zOff + 0] = (int)c;
		c >>>= 32;
		c += xVal * (y_[yOff + 1] & M) + (z_[zOff + 1] & M);
		z_[zOff + 1] = (int)c;
		c >>>= 32;
		c += xVal * (y_[yOff + 2] & M) + (z_[zOff + 2] & M);
		z_[zOff + 2] = (int)c;
		c >>>= 32;
		c += xVal * (y_[yOff + 3] & M) + (z_[zOff + 3] & M);
		z_[zOff + 3] = (int)c;
		c >>>= 32;
		c += xVal * (y_[yOff + 4] & M) + (z_[zOff + 4] & M);
		z_[zOff + 4] = (int)c;
		c >>>= 32;
		c += xVal * (y_[yOff + 5] & M) + (z_[zOff + 5] & M);
		z_[zOff + 5] = (int)c;
		c >>>= 32;
		c += xVal * (y_[yOff + 6] & M) + (z_[zOff + 6] & M);
		z_[zOff + 6] = (int)c;
		c >>>= 32;
		c += xVal * (y_[yOff + 7] & M) + (z_[zOff + 7] & M);
		z_[zOff + 7] = (int)c;
		c >>>= 32;
		return unchecked((uint)((int)c));
	}

	public static uint Mul33DWordAdd(uint x, ulong y, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		long y_ = unchecked((long)(y));
		int[] z_ = ((int[])(object)z);
		// assert x >>> 31 == 0;
		// assert zOff <= 4;
		long c = 0;
		long xVal = x_ & M;
		long y00 = y_ & M;
		c += xVal * y00 + (z_[zOff + 0] & M);
		z_[zOff + 0] = (int)c;
		c >>>= 32;
		long y01 = y_ >>> 32;
		c += xVal * y01 + y00 + (z_[zOff + 1] & M);
		z_[zOff + 1] = (int)c;
		c >>>= 32;
		c += y01 + (z_[zOff + 2] & M);
		z_[zOff + 2] = (int)c;
		c >>>= 32;
		c += (z_[zOff + 3] & M);
		z_[zOff + 3] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(Nat.IncAt(8, (uint[])(object)(z_), zOff, 4)))));
	}

	public static uint Mul33WordAdd(uint x, uint y, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		int y_ = unchecked((int)(y));
		int[] z_ = ((int[])(object)z);
		// assert x >>> 31 == 0;
		// assert zOff <= 5;
		long c = 0;
		long xVal = x_ & M;
		long yVal = y_ & M;
		c += yVal * xVal + (z_[zOff + 0] & M);
		z_[zOff + 0] = (int)c;
		c >>>= 32;
		c += yVal + (z_[zOff + 1] & M);
		z_[zOff + 1] = (int)c;
		c >>>= 32;
		c += (z_[zOff + 2] & M);
		z_[zOff + 2] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(Nat.IncAt(8, (uint[])(object)(z_), zOff, 3)))));
	}

	public static uint MulWordDwordAdd(uint x, ulong y, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		long y_ = unchecked((long)(y));
		int[] z_ = ((int[])(object)z);
		// assert zOff <= 5;
		long c = 0;
		long xVal = x_ & M;
		c += xVal * (y_ & M) + (z_[zOff + 0] & M);
		z_[zOff + 0] = (int)c;
		c >>>= 32;
		c += xVal * (y_ >>> 32) + (z_[zOff + 1] & M);
		z_[zOff + 1] = (int)c;
		c >>>= 32;
		c += (z_[zOff + 2] & M);
		z_[zOff + 2] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(Nat.IncAt(8, (uint[])(object)(z_), zOff, 3)))));
	}

	public static uint MulWord(uint x, uint[] y, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		long xVal = x_ & M;
		int i = 0;
		do {
			c += xVal * (y_[i] & M);
			z_[zOff + i] = (int)c;
			c >>>= 32;
		} while (++i < 8);
		return unchecked((uint)((int)c));
	}

	public static void Square(uint[] x, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] zz_ = ((int[])(object)zz);
		long x_0 = x_[0] & M;
		long zz_1;
		int c = 0;
		int w;
		{
			int i = 7;
			int j = 16;
			do {
				long xVal = (x_[i--] & M);
				long p = xVal * xVal;
				zz_[--j] = (c << 31) | (int)(p >>> 33);
				zz_[--j] = (int)(p >>> 1);
				c = (int)p;
			} while (i > 0);
			{
				long p = x_0 * x_0;
				zz_1 = ((c << 31) & M) | (p >>> 33);
				zz_[0] = (int)p;
				c = (int)(p >>> 32) & 1;
			}
		}
		long x_1 = x_[1] & M;
		long zz_2 = zz_[2] & M;
		{
			zz_1 += x_1 * x_0;
			w = (int)zz_1;
			zz_[1] = (w << 1) | c;
			c = w >>> 31;
			zz_2 += zz_1 >>> 32;
		}
		long x_2 = x_[2] & M;
		long zz_3 = zz_[3] & M;
		long zz_4 = zz_[4] & M;
		{
			zz_2 += x_2 * x_0;
			w = (int)zz_2;
			zz_[2] = (w << 1) | c;
			c = w >>> 31;
			zz_3 += (zz_2 >>> 32) + x_2 * x_1;
			zz_4 += zz_3 >>> 32;
			zz_3 &= M;
		}
		long x_3 = x_[3] & M;
		long zz_5 = (zz_[5] & M) + (zz_4 >>> 32);
		zz_4 &= M;
		long zz_6 = (zz_[6] & M) + (zz_5 >>> 32);
		zz_5 &= M;
		{
			zz_3 += x_3 * x_0;
			w = (int)zz_3;
			zz_[3] = (w << 1) | c;
			c = w >>> 31;
			zz_4 += (zz_3 >>> 32) + x_3 * x_1;
			zz_5 += (zz_4 >>> 32) + x_3 * x_2;
			zz_4 &= M;
			zz_6 += zz_5 >>> 32;
			zz_5 &= M;
		}
		long x_4 = x_[4] & M;
		long zz_7 = (zz_[7] & M) + (zz_6 >>> 32);
		zz_6 &= M;
		long zz_8 = (zz_[8] & M) + (zz_7 >>> 32);
		zz_7 &= M;
		{
			zz_4 += x_4 * x_0;
			w = (int)zz_4;
			zz_[4] = (w << 1) | c;
			c = w >>> 31;
			zz_5 += (zz_4 >>> 32) + x_4 * x_1;
			zz_6 += (zz_5 >>> 32) + x_4 * x_2;
			zz_5 &= M;
			zz_7 += (zz_6 >>> 32) + x_4 * x_3;
			zz_6 &= M;
			zz_8 += zz_7 >>> 32;
			zz_7 &= M;
		}
		long x_5 = x_[5] & M;
		long zz_9 = (zz_[9] & M) + (zz_8 >>> 32);
		zz_8 &= M;
		long zz_10 = (zz_[10] & M) + (zz_9 >>> 32);
		zz_9 &= M;
		{
			zz_5 += x_5 * x_0;
			w = (int)zz_5;
			zz_[5] = (w << 1) | c;
			c = w >>> 31;
			zz_6 += (zz_5 >>> 32) + x_5 * x_1;
			zz_7 += (zz_6 >>> 32) + x_5 * x_2;
			zz_6 &= M;
			zz_8 += (zz_7 >>> 32) + x_5 * x_3;
			zz_7 &= M;
			zz_9 += (zz_8 >>> 32) + x_5 * x_4;
			zz_8 &= M;
			zz_10 += zz_9 >>> 32;
			zz_9 &= M;
		}
		long x_6 = x_[6] & M;
		long zz_11 = (zz_[11] & M) + (zz_10 >>> 32);
		zz_10 &= M;
		long zz_12 = (zz_[12] & M) + (zz_11 >>> 32);
		zz_11 &= M;
		{
			zz_6 += x_6 * x_0;
			w = (int)zz_6;
			zz_[6] = (w << 1) | c;
			c = w >>> 31;
			zz_7 += (zz_6 >>> 32) + x_6 * x_1;
			zz_8 += (zz_7 >>> 32) + x_6 * x_2;
			zz_7 &= M;
			zz_9 += (zz_8 >>> 32) + x_6 * x_3;
			zz_8 &= M;
			zz_10 += (zz_9 >>> 32) + x_6 * x_4;
			zz_9 &= M;
			zz_11 += (zz_10 >>> 32) + x_6 * x_5;
			zz_10 &= M;
			zz_12 += zz_11 >>> 32;
			zz_11 &= M;
		}
		long x_7 = x_[7] & M;
		long zz_13 = (zz_[13] & M) + (zz_12 >>> 32);
		zz_12 &= M;
		long zz_14 = (zz_[14] & M) + (zz_13 >>> 32);
		zz_13 &= M;
		{
			zz_7 += x_7 * x_0;
			w = (int)zz_7;
			zz_[7] = (w << 1) | c;
			c = w >>> 31;
			zz_8 += (zz_7 >>> 32) + x_7 * x_1;
			zz_9 += (zz_8 >>> 32) + x_7 * x_2;
			zz_10 += (zz_9 >>> 32) + x_7 * x_3;
			zz_11 += (zz_10 >>> 32) + x_7 * x_4;
			zz_12 += (zz_11 >>> 32) + x_7 * x_5;
			zz_13 += (zz_12 >>> 32) + x_7 * x_6;
			zz_14 += zz_13 >>> 32;
		}
		w = (int)zz_8;
		zz_[8] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_9;
		zz_[9] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_10;
		zz_[10] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_11;
		zz_[11] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_12;
		zz_[12] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_13;
		zz_[13] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_14;
		zz_[14] = (w << 1) | c;
		c = w >>> 31;
		w = zz_[15] + (int)(zz_14 >>> 32);
		zz_[15] = (w << 1) | c;
	}

	public static void Square(uint[] x, int xOff, uint[] zz, int zzOff) {
		int[] x_ = ((int[])(object)x);
		int[] zz_ = ((int[])(object)zz);
		long x_0 = x_[xOff + 0] & M;
		long zz_1;
		int c = 0;
		int w;
		{
			int i = 7;
			int j = 16;
			do {
				long xVal = (x_[xOff + i--] & M);
				long p = xVal * xVal;
				zz_[zzOff + --j] = (c << 31) | (int)(p >>> 33);
				zz_[zzOff + --j] = (int)(p >>> 1);
				c = (int)p;
			} while (i > 0);
			{
				long p = x_0 * x_0;
				zz_1 = ((c << 31) & M) | (p >>> 33);
				zz_[zzOff + 0] = (int)p;
				c = (int)(p >>> 32) & 1;
			}
		}
		long x_1 = x_[xOff + 1] & M;
		long zz_2 = zz_[zzOff + 2] & M;
		{
			zz_1 += x_1 * x_0;
			w = (int)zz_1;
			zz_[zzOff + 1] = (w << 1) | c;
			c = w >>> 31;
			zz_2 += zz_1 >>> 32;
		}
		long x_2 = x_[xOff + 2] & M;
		long zz_3 = zz_[zzOff + 3] & M;
		long zz_4 = zz_[zzOff + 4] & M;
		{
			zz_2 += x_2 * x_0;
			w = (int)zz_2;
			zz_[zzOff + 2] = (w << 1) | c;
			c = w >>> 31;
			zz_3 += (zz_2 >>> 32) + x_2 * x_1;
			zz_4 += zz_3 >>> 32;
			zz_3 &= M;
		}
		long x_3 = x_[xOff + 3] & M;
		long zz_5 = (zz_[zzOff + 5] & M) + (zz_4 >>> 32);
		zz_4 &= M;
		long zz_6 = (zz_[zzOff + 6] & M) + (zz_5 >>> 32);
		zz_5 &= M;
		{
			zz_3 += x_3 * x_0;
			w = (int)zz_3;
			zz_[zzOff + 3] = (w << 1) | c;
			c = w >>> 31;
			zz_4 += (zz_3 >>> 32) + x_3 * x_1;
			zz_5 += (zz_4 >>> 32) + x_3 * x_2;
			zz_4 &= M;
			zz_6 += zz_5 >>> 32;
			zz_5 &= M;
		}
		long x_4 = x_[xOff + 4] & M;
		long zz_7 = (zz_[zzOff + 7] & M) + (zz_6 >>> 32);
		zz_6 &= M;
		long zz_8 = (zz_[zzOff + 8] & M) + (zz_7 >>> 32);
		zz_7 &= M;
		{
			zz_4 += x_4 * x_0;
			w = (int)zz_4;
			zz_[zzOff + 4] = (w << 1) | c;
			c = w >>> 31;
			zz_5 += (zz_4 >>> 32) + x_4 * x_1;
			zz_6 += (zz_5 >>> 32) + x_4 * x_2;
			zz_5 &= M;
			zz_7 += (zz_6 >>> 32) + x_4 * x_3;
			zz_6 &= M;
			zz_8 += zz_7 >>> 32;
			zz_7 &= M;
		}
		long x_5 = x_[xOff + 5] & M;
		long zz_9 = (zz_[zzOff + 9] & M) + (zz_8 >>> 32);
		zz_8 &= M;
		long zz_10 = (zz_[zzOff + 10] & M) + (zz_9 >>> 32);
		zz_9 &= M;
		{
			zz_5 += x_5 * x_0;
			w = (int)zz_5;
			zz_[zzOff + 5] = (w << 1) | c;
			c = w >>> 31;
			zz_6 += (zz_5 >>> 32) + x_5 * x_1;
			zz_7 += (zz_6 >>> 32) + x_5 * x_2;
			zz_6 &= M;
			zz_8 += (zz_7 >>> 32) + x_5 * x_3;
			zz_7 &= M;
			zz_9 += (zz_8 >>> 32) + x_5 * x_4;
			zz_8 &= M;
			zz_10 += zz_9 >>> 32;
			zz_9 &= M;
		}
		long x_6 = x_[xOff + 6] & M;
		long zz_11 = (zz_[zzOff + 11] & M) + (zz_10 >>> 32);
		zz_10 &= M;
		long zz_12 = (zz_[zzOff + 12] & M) + (zz_11 >>> 32);
		zz_11 &= M;
		{
			zz_6 += x_6 * x_0;
			w = (int)zz_6;
			zz_[zzOff + 6] = (w << 1) | c;
			c = w >>> 31;
			zz_7 += (zz_6 >>> 32) + x_6 * x_1;
			zz_8 += (zz_7 >>> 32) + x_6 * x_2;
			zz_7 &= M;
			zz_9 += (zz_8 >>> 32) + x_6 * x_3;
			zz_8 &= M;
			zz_10 += (zz_9 >>> 32) + x_6 * x_4;
			zz_9 &= M;
			zz_11 += (zz_10 >>> 32) + x_6 * x_5;
			zz_10 &= M;
			zz_12 += zz_11 >>> 32;
			zz_11 &= M;
		}
		long x_7 = x_[xOff + 7] & M;
		long zz_13 = (zz_[zzOff + 13] & M) + (zz_12 >>> 32);
		zz_12 &= M;
		long zz_14 = (zz_[zzOff + 14] & M) + (zz_13 >>> 32);
		zz_13 &= M;
		{
			zz_7 += x_7 * x_0;
			w = (int)zz_7;
			zz_[zzOff + 7] = (w << 1) | c;
			c = w >>> 31;
			zz_8 += (zz_7 >>> 32) + x_7 * x_1;
			zz_9 += (zz_8 >>> 32) + x_7 * x_2;
			zz_10 += (zz_9 >>> 32) + x_7 * x_3;
			zz_11 += (zz_10 >>> 32) + x_7 * x_4;
			zz_12 += (zz_11 >>> 32) + x_7 * x_5;
			zz_13 += (zz_12 >>> 32) + x_7 * x_6;
			zz_14 += zz_13 >>> 32;
		}
		w = (int)zz_8;
		zz_[zzOff + 8] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_9;
		zz_[zzOff + 9] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_10;
		zz_[zzOff + 10] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_11;
		zz_[zzOff + 11] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_12;
		zz_[zzOff + 12] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_13;
		zz_[zzOff + 13] = (w << 1) | c;
		c = w >>> 31;
		w = (int)zz_14;
		zz_[zzOff + 14] = (w << 1) | c;
		c = w >>> 31;
		w = zz_[zzOff + 15] + (int)(zz_14 >>> 32);
		zz_[zzOff + 15] = (w << 1) | c;
	}

	public static int Sub(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		c += (x_[0] & M) - (y_[0] & M);
		z_[0] = (int)c;
		c >>= 32;
		c += (x_[1] & M) - (y_[1] & M);
		z_[1] = (int)c;
		c >>= 32;
		c += (x_[2] & M) - (y_[2] & M);
		z_[2] = (int)c;
		c >>= 32;
		c += (x_[3] & M) - (y_[3] & M);
		z_[3] = (int)c;
		c >>= 32;
		c += (x_[4] & M) - (y_[4] & M);
		z_[4] = (int)c;
		c >>= 32;
		c += (x_[5] & M) - (y_[5] & M);
		z_[5] = (int)c;
		c >>= 32;
		c += (x_[6] & M) - (y_[6] & M);
		z_[6] = (int)c;
		c >>= 32;
		c += (x_[7] & M) - (y_[7] & M);
		z_[7] = (int)c;
		c >>= 32;
		return (int)c;
	}

	public static int Sub(uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		c += (x_[xOff + 0] & M) - (y_[yOff + 0] & M);
		z_[zOff + 0] = (int)c;
		c >>= 32;
		c += (x_[xOff + 1] & M) - (y_[yOff + 1] & M);
		z_[zOff + 1] = (int)c;
		c >>= 32;
		c += (x_[xOff + 2] & M) - (y_[yOff + 2] & M);
		z_[zOff + 2] = (int)c;
		c >>= 32;
		c += (x_[xOff + 3] & M) - (y_[yOff + 3] & M);
		z_[zOff + 3] = (int)c;
		c >>= 32;
		c += (x_[xOff + 4] & M) - (y_[yOff + 4] & M);
		z_[zOff + 4] = (int)c;
		c >>= 32;
		c += (x_[xOff + 5] & M) - (y_[yOff + 5] & M);
		z_[zOff + 5] = (int)c;
		c >>= 32;
		c += (x_[xOff + 6] & M) - (y_[yOff + 6] & M);
		z_[zOff + 6] = (int)c;
		c >>= 32;
		c += (x_[xOff + 7] & M) - (y_[yOff + 7] & M);
		z_[zOff + 7] = (int)c;
		c >>= 32;
		return (int)c;
	}

	public static int SubBothFrom(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		c += (z_[0] & M) - (x_[0] & M) - (y_[0] & M);
		z_[0] = (int)c;
		c >>= 32;
		c += (z_[1] & M) - (x_[1] & M) - (y_[1] & M);
		z_[1] = (int)c;
		c >>= 32;
		c += (z_[2] & M) - (x_[2] & M) - (y_[2] & M);
		z_[2] = (int)c;
		c >>= 32;
		c += (z_[3] & M) - (x_[3] & M) - (y_[3] & M);
		z_[3] = (int)c;
		c >>= 32;
		c += (z_[4] & M) - (x_[4] & M) - (y_[4] & M);
		z_[4] = (int)c;
		c >>= 32;
		c += (z_[5] & M) - (x_[5] & M) - (y_[5] & M);
		z_[5] = (int)c;
		c >>= 32;
		c += (z_[6] & M) - (x_[6] & M) - (y_[6] & M);
		z_[6] = (int)c;
		c >>= 32;
		c += (z_[7] & M) - (x_[7] & M) - (y_[7] & M);
		z_[7] = (int)c;
		c >>= 32;
		return (int)c;
	}

	public static int SubFrom(int[] x, int[] z) {
		long c = 0;
		c += (z[0] & M) - (x[0] & M);
		z[0] = (int)c;
		c >>= 32;
		c += (z[1] & M) - (x[1] & M);
		z[1] = (int)c;
		c >>= 32;
		c += (z[2] & M) - (x[2] & M);
		z[2] = (int)c;
		c >>= 32;
		c += (z[3] & M) - (x[3] & M);
		z[3] = (int)c;
		c >>= 32;
		c += (z[4] & M) - (x[4] & M);
		z[4] = (int)c;
		c >>= 32;
		c += (z[5] & M) - (x[5] & M);
		z[5] = (int)c;
		c >>= 32;
		c += (z[6] & M) - (x[6] & M);
		z[6] = (int)c;
		c >>= 32;
		c += (z[7] & M) - (x[7] & M);
		z[7] = (int)c;
		c >>= 32;
		return (int)c;
	}

	public static int SubFrom(uint[] x, uint[] z, int cIn) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		long c = cIn & M;
		c += (z_[0] & M) - (x_[0] & M);
		z_[0] = (int)c;
		c >>= 32;
		c += (z_[1] & M) - (x_[1] & M);
		z_[1] = (int)c;
		c >>= 32;
		c += (z_[2] & M) - (x_[2] & M);
		z_[2] = (int)c;
		c >>= 32;
		c += (z_[3] & M) - (x_[3] & M);
		z_[3] = (int)c;
		c >>= 32;
		c += (z_[4] & M) - (x_[4] & M);
		z_[4] = (int)c;
		c >>= 32;
		c += (z_[5] & M) - (x_[5] & M);
		z_[5] = (int)c;
		c >>= 32;
		c += (z_[6] & M) - (x_[6] & M);
		z_[6] = (int)c;
		c >>= 32;
		c += (z_[7] & M) - (x_[7] & M);
		z_[7] = (int)c;
		c >>= 32;
		return (int)c;
	}

	public static int SubFrom(int[] x, int xOff, int[] z, int zOff) {
		long c = 0;
		c += (z[zOff + 0] & M) - (x[xOff + 0] & M);
		z[zOff + 0] = (int)c;
		c >>= 32;
		c += (z[zOff + 1] & M) - (x[xOff + 1] & M);
		z[zOff + 1] = (int)c;
		c >>= 32;
		c += (z[zOff + 2] & M) - (x[xOff + 2] & M);
		z[zOff + 2] = (int)c;
		c >>= 32;
		c += (z[zOff + 3] & M) - (x[xOff + 3] & M);
		z[zOff + 3] = (int)c;
		c >>= 32;
		c += (z[zOff + 4] & M) - (x[xOff + 4] & M);
		z[zOff + 4] = (int)c;
		c >>= 32;
		c += (z[zOff + 5] & M) - (x[xOff + 5] & M);
		z[zOff + 5] = (int)c;
		c >>= 32;
		c += (z[zOff + 6] & M) - (x[xOff + 6] & M);
		z[zOff + 6] = (int)c;
		c >>= 32;
		c += (z[zOff + 7] & M) - (x[xOff + 7] & M);
		z[zOff + 7] = (int)c;
		c >>= 32;
		return (int)c;
	}

	public static int SubFrom(uint[] x, int xOff, uint[] z, int zOff, int cIn) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		long c = cIn & M;
		c += (z_[zOff + 0] & M) - (x_[xOff + 0] & M);
		z_[zOff + 0] = (int)c;
		c >>= 32;
		c += (z_[zOff + 1] & M) - (x_[xOff + 1] & M);
		z_[zOff + 1] = (int)c;
		c >>= 32;
		c += (z_[zOff + 2] & M) - (x_[xOff + 2] & M);
		z_[zOff + 2] = (int)c;
		c >>= 32;
		c += (z_[zOff + 3] & M) - (x_[xOff + 3] & M);
		z_[zOff + 3] = (int)c;
		c >>= 32;
		c += (z_[zOff + 4] & M) - (x_[xOff + 4] & M);
		z_[zOff + 4] = (int)c;
		c >>= 32;
		c += (z_[zOff + 5] & M) - (x_[xOff + 5] & M);
		z_[zOff + 5] = (int)c;
		c >>= 32;
		c += (z_[zOff + 6] & M) - (x_[xOff + 6] & M);
		z_[zOff + 6] = (int)c;
		c >>= 32;
		c += (z_[zOff + 7] & M) - (x_[xOff + 7] & M);
		z_[zOff + 7] = (int)c;
		c >>= 32;
		return (int)c;
	}

	public static BigInteger ToBigInteger(uint[] x) {
		int[] x_ = ((int[])(object)x);
		byte[] bs = new byte[32];
		for (int i = 0; i < 8; ++i) {
			int x_i = x_[i];
			if (x_i != 0) {
				Pack.IntToBigEndian(x_i, bs, (7 - i) << 2);
			}
		}
		return new BigInteger(1, bs);
	}

	public static BigInteger ToBigInteger64(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		byte[] bs = new byte[32];
		for (int i = 0; i < 4; ++i) {
			long x_i = x_[i];
			if (x_i != 0L) {
				Pack.LongToBigEndian(x_i, bs, (3 - i) << 3);
			}
		}
		return new BigInteger(1, bs);
	}

	public static void Zero(uint[] z) {
		int[] z_ = ((int[])(object)z);
		z_[0] = 0;
		z_[1] = 0;
		z_[2] = 0;
		z_[3] = 0;
		z_[4] = 0;
		z_[5] = 0;
		z_[6] = 0;
		z_[7] = 0;
	}
}
