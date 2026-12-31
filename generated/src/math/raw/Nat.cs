namespace Org.BouncyCastle.Math.Raw;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public abstract partial class Nat {
	private const long M = 0xFFFFFFFFL;

	public static uint Add(int len, uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[i] & M) + (y_[i] & M);
			z_[i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static uint Add33At(int len, uint x, uint[] z, int zPos) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 2);
		long c = (z_[zPos + 0] & M) + (x_ & M);
		z_[zPos + 0] = (int)c;
		c >>>= 32;
		c += (z_[zPos + 1] & M) + 1L;
		z_[zPos + 1] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), zPos + 2)))));
	}

	public static uint Add33At(int len, uint x, uint[] z, int zOff, int zPos) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 2);
		long c = (z_[zOff + zPos] & M) + (x_ & M);
		z_[zOff + zPos] = (int)c;
		c >>>= 32;
		c += (z_[zOff + zPos + 1] & M) + 1L;
		z_[zOff + zPos + 1] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), zOff, zPos + 2)))));
	}

	public static uint Add33To(int len, uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long c = (z_[0] & M) + (x_ & M);
		z_[0] = (int)c;
		c >>>= 32;
		c += (z_[1] & M) + 1L;
		z_[1] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), 2)))));
	}

	public static uint Add33To(int len, uint x, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long c = (z_[zOff + 0] & M) + (x_ & M);
		z_[zOff + 0] = (int)c;
		c >>>= 32;
		c += (z_[zOff + 1] & M) + 1L;
		z_[zOff + 1] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), zOff, 2)))));
	}

	public static uint AddBothTo(int len, uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[i] & M) + (y_[i] & M) + (z_[i] & M);
			z_[i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static uint AddBothTo(int len, uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[xOff + i] & M) + (y_[yOff + i] & M) + (z_[zOff + i] & M);
			z_[zOff + i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static uint AddDWordAt(int len, ulong x, uint[] z, int zPos) {
		long x_ = unchecked((long)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 2);
		long c = (z_[zPos + 0] & M) + (x_ & M);
		z_[zPos + 0] = (int)c;
		c >>>= 32;
		c += (z_[zPos + 1] & M) + (x_ >>> 32);
		z_[zPos + 1] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), zPos + 2)))));
	}

	public static uint AddDWordAt(int len, ulong x, uint[] z, int zOff, int zPos) {
		long x_ = unchecked((long)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 2);
		long c = (z_[zOff + zPos] & M) + (x_ & M);
		z_[zOff + zPos] = (int)c;
		c >>>= 32;
		c += (z_[zOff + zPos + 1] & M) + (x_ >>> 32);
		z_[zOff + zPos + 1] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), zOff, zPos + 2)))));
	}

	public static uint AddDWordTo(int len, ulong x, uint[] z) {
		long x_ = unchecked((long)(x));
		int[] z_ = ((int[])(object)z);
		long c = (z_[0] & M) + (x_ & M);
		z_[0] = (int)c;
		c >>>= 32;
		c += (z_[1] & M) + (x_ >>> 32);
		z_[1] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), 2)))));
	}

	public static uint AddDWordTo(int len, ulong x, uint[] z, int zOff) {
		long x_ = unchecked((long)(x));
		int[] z_ = ((int[])(object)z);
		long c = (z_[zOff + 0] & M) + (x_ & M);
		z_[zOff + 0] = (int)c;
		c >>>= 32;
		c += (z_[zOff + 1] & M) + (x_ >>> 32);
		z_[zOff + 1] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), zOff, 2)))));
	}

	public static uint AddTo(int len, uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[i] & M) + (z_[i] & M);
			z_[i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static uint AddTo(int len, uint[] x, int xOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[xOff + i] & M) + (z_[zOff + i] & M);
			z_[zOff + i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static uint AddTo(int len, uint[] x, uint[] z, uint cIn) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int cIn_ = unchecked((int)(cIn));
		long c = cIn_ & M;
		for (int i = 0; i < len; ++i) {
			c += (x_[i] & M) + (z_[i] & M);
			z_[i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static uint AddTo(int len, uint[] x, int xOff, uint[] z, int zOff, uint cIn) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int cIn_ = unchecked((int)(cIn));
		long c = cIn_ & M;
		for (int i = 0; i < len; ++i) {
			c += (x_[xOff + i] & M) + (z_[zOff + i] & M);
			z_[zOff + i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static uint AddToEachOther(int len, uint[] u, uint[] v) {
		int[] u_ = ((int[])(object)u);
		int[] v_ = ((int[])(object)v);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (u_[i] & M) + (v_[i] & M);
			u_[i] = (int)c;
			v_[i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static uint AddToEachOther(int len, uint[] u, int uOff, uint[] v, int vOff) {
		int[] u_ = ((int[])(object)u);
		int[] v_ = ((int[])(object)v);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (u_[uOff + i] & M) + (v_[vOff + i] & M);
			u_[uOff + i] = (int)c;
			v_[vOff + i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static uint AddWordAt(int len, uint x, uint[] z, int zPos) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 1);
		long c = (x_ & M) + (z_[zPos] & M);
		z_[zPos] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), zPos + 1)))));
	}

	public static uint AddWordAt(int len, uint x, uint[] z, int zOff, int zPos) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 1);
		long c = (x_ & M) + (z_[zOff + zPos] & M);
		z_[zOff + zPos] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), zOff, zPos + 1)))));
	}

	public static uint AddWordTo(int len, uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long c = (x_ & M) + (z_[0] & M);
		z_[0] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), 1)))));
	}

	public static uint AddWordTo(int len, uint x, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long c = (x_ & M) + (z_[zOff] & M);
		z_[zOff] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), zOff, 1)))));
	}

	public static uint CAdd(int len, int mask, uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long MASK = -(mask & 1) & M;
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[i] & M) + (y_[i] & MASK);
			z_[i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static uint CAddTo(int len, int mask, uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		long MASK = -(mask & 1) & M;
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (z_[i] & M) + (x_[i] & MASK);
			z_[i] = (int)c;
			c >>>= 32;
		}
		return unchecked((uint)((int)c));
	}

	public static void CMov(int len, int mask, uint[] x, int xOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		mask = -(mask & 1);
		for (int i = 0; i < len; ++i) {
			int z_i = z_[zOff + i];
			int diff = z_i ^ x_[xOff + i];
			z_i ^= (diff & mask);
			z_[zOff + i] = z_i;
		}
		//        final int half = 0x55555555, rest = half << (-mask);
		//
		//        for (int i = 0; i < len; ++i)
		//        {
		//            int z_i = z[zOff + i], diff = z_i ^ x[xOff + i];
		//            z_i ^= (diff & half);
		//            z_i ^= (diff & rest);
		//            z[zOff + i] = z_i;
		//        }
	}

	public static int Compare(int len, uint[] x, uint[] y) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		for (int i = len - 1; i >= 0; --i) {
			int x_i = x_[i] + Integer.MIN_VALUE;
			int y_i = y_[i] + Integer.MIN_VALUE;
			if (x_i < y_i) {
				return -1;
			}
			if (x_i > y_i) {
				return 1;
			}
		}
		return 0;
	}

	public static int Compare(int len, uint[] x, int xOff, uint[] y, int yOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		for (int i = len - 1; i >= 0; --i) {
			int x_i = x_[xOff + i] + Integer.MIN_VALUE;
			int y_i = y_[yOff + i] + Integer.MIN_VALUE;
			if (x_i < y_i) {
				return -1;
			}
			if (x_i > y_i) {
				return 1;
			}
		}
		return 0;
	}

	public static uint[] Copy(int len, uint[] x) {
		int[] x_ = ((int[])(object)x);
		int[] z = new int[len];
		JavaSystem.Arraycopy(x_, 0, z, 0, len);
		return (uint[])(object)(z);
	}

	public static void Copy(int len, uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		JavaSystem.Arraycopy(x_, 0, z_, 0, len);
	}

	public static void Copy(int len, uint[] x, int xOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		JavaSystem.Arraycopy(x_, xOff, z_, zOff, len);
	}

	public static ulong[] Copy64(int len, ulong[] x) {
		long[] x_ = ((long[])(object)x);
		long[] z = new long[len];
		JavaSystem.Arraycopy(x_, 0, z, 0, len);
		return (ulong[])(object)(z);
	}

	public static void Copy64(int len, ulong[] x, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		JavaSystem.Arraycopy(x_, 0, z_, 0, len);
	}

	public static void Copy64(int len, ulong[] x, int xOff, ulong[] z, int zOff) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		JavaSystem.Arraycopy(x_, xOff, z_, zOff, len);
	}

	public static uint[] Create(int len) {
		return (uint[])(object)(new int[len]);
	}

	public static ulong[] Create64(int len) {
		return (ulong[])(object)(new long[len]);
	}

	public static int CSub(int len, int mask, uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long MASK = -(mask & 1) & M;
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[i] & M) - (y_[i] & MASK);
			z_[i] = (int)c;
			c >>= 32;
		}
		return (int)c;
	}

	public static int CSub(int len, int mask, uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long MASK = -(mask & 1) & M;
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[xOff + i] & M) - (y_[yOff + i] & MASK);
			z_[zOff + i] = (int)c;
			c >>= 32;
		}
		return (int)c;
	}

	public static uint CZero(uint x) {
		int x_ = unchecked((int)(x));
		return unchecked((uint)(((x_ - 1) & ~x_) >> 31));
	}

	public static ulong CZero64(ulong x) {
		long x_ = unchecked((long)(x));
		return unchecked((ulong)(((x_ - 1) & ~x_) >> 63));
	}

	public static int Dec(int len, uint[] z) {
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			if (--z_[i] != -1) {
				return 0;
			}
		}
		return -1;
	}

	public static int Dec(int len, uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int i = 0;
		while (i < len) {
			int c = x_[i] - 1;
			z_[i] = c;
			++i;
			if (c != -1) {
				while (i < len) {
					z_[i] = x_[i];
					++i;
				}
				return 0;
			}
		}
		return -1;
	}

	public static int DecAt(int len, uint[] z, int zPos) {
		int[] z_ = ((int[])(object)z);
		// assert zPos <= len;
		for (int i = zPos; i < len; ++i) {
			if (--z_[i] != -1) {
				return 0;
			}
		}
		return -1;
	}

	public static int DecAt(int len, uint[] z, int zOff, int zPos) {
		int[] z_ = ((int[])(object)z);
		// assert zPos <= len;
		for (int i = zPos; i < len; ++i) {
			if (--z_[zOff + i] != -1) {
				return 0;
			}
		}
		return -1;
	}

	public static bool Diff(int len, int[] x, int xOff, int[] y, int yOff, int[] z, int zOff) {
		bool pos = Gte(len, x, xOff, y, yOff);
		if (pos) {
			Sub(len, (uint[])(object)(x), xOff, (uint[])(object)(y), yOff, (uint[])(object)(z), zOff);
		}
		else {
			Sub(len, (uint[])(object)(y), yOff, (uint[])(object)(x), xOff, (uint[])(object)(z), zOff);
		}
		return pos;
	}

	public static bool Eq(int len, uint[] x, uint[] y) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		for (int i = len - 1; i >= 0; --i) {
			if (x_[i] != y_[i]) {
				return false;
			}
		}
		return true;
	}

	public static int EqualTo(int len, int[] x, int y) {
		int d = x[0] ^ y;
		for (int i = 1; i < len; ++i) {
			d |= x[i];
		}
		return unchecked((int)(CZero(unchecked((uint)(d)))));
	}

	public static uint EqualTo(int len, uint[] x, int xOff, uint y) {
		int[] x_ = ((int[])(object)x);
		int y_ = unchecked((int)(y));
		int d = x_[xOff] ^ y_;
		for (int i = 1; i < len; ++i) {
			d |= x_[xOff + i];
		}
		return unchecked((uint)(unchecked((int)(CZero(unchecked((uint)(d)))))));
	}

	public static int EqualTo(int len, int[] x, int[] y) {
		int d = 0;
		for (int i = 0; i < len; ++i) {
			d |= x[i] ^ y[i];
		}
		return unchecked((int)(CZero(unchecked((uint)(d)))));
	}

	public static uint EqualTo(int len, uint[] x, int xOff, uint[] y, int yOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int d = 0;
		for (int i = 0; i < len; ++i) {
			d |= x_[xOff + i] ^ y_[yOff + i];
		}
		return unchecked((uint)(unchecked((int)(CZero(unchecked((uint)(d)))))));
	}

	public static long EqualTo64(int len, long[] x, long y) {
		long d = x[0] ^ y;
		for (int i = 1; i < len; ++i) {
			d |= x[i];
		}
		return unchecked((long)(CZero64(unchecked((ulong)(d)))));
	}

	public static ulong EqualTo64(int len, ulong[] x, int xOff, ulong y) {
		long[] x_ = ((long[])(object)x);
		long y_ = unchecked((long)(y));
		long d = x_[xOff] ^ y_;
		for (int i = 1; i < len; ++i) {
			d |= x_[xOff + i];
		}
		return unchecked((ulong)(unchecked((long)(CZero64(unchecked((ulong)(d)))))));
	}

	public static long EqualTo64(int len, long[] x, long[] y) {
		long d = 0L;
		for (int i = 0; i < len; ++i) {
			d |= x[i] ^ y[i];
		}
		return unchecked((long)(CZero64(unchecked((ulong)(d)))));
	}

	public static ulong EqualTo64(int len, ulong[] x, int xOff, ulong[] y, int yOff) {
		long[] x_ = ((long[])(object)x);
		long[] y_ = ((long[])(object)y);
		long d = 0L;
		for (int i = 0; i < len; ++i) {
			d |= x_[xOff + i] ^ y_[yOff + i];
		}
		return unchecked((ulong)(unchecked((long)(CZero64(unchecked((ulong)(d)))))));
	}

	public static int EqualToZero(int len, int[] x) {
		int d = 0;
		for (int i = 0; i < len; ++i) {
			d |= x[i];
		}
		return unchecked((int)(CZero(unchecked((uint)(d)))));
	}

	public static uint EqualToZero(int len, uint[] x, int xOff) {
		int[] x_ = ((int[])(object)x);
		int d = 0;
		for (int i = 0; i < len; ++i) {
			d |= x_[xOff + i];
		}
		return unchecked((uint)(unchecked((int)(CZero(unchecked((uint)(d)))))));
	}

	public static long EqualToZero64(int len, long[] x) {
		long d = 0L;
		for (int i = 0; i < len; ++i) {
			d |= x[i];
		}
		return unchecked((long)(CZero64(unchecked((ulong)(d)))));
	}

	public static ulong EqualToZero64(int len, ulong[] x, int xOff) {
		long[] x_ = ((long[])(object)x);
		long d = 0L;
		for (int i = 0; i < len; ++i) {
			d |= x_[xOff + i];
		}
		return unchecked((ulong)(unchecked((long)(CZero64(unchecked((ulong)(d)))))));
	}

	public static uint[] FromBigInteger(int bits, BigInteger x) {
		if (x.Signum() < 0 || x.BitLength() > bits) {
			throw new System.ArgumentException();
		}
		int len = (bits + 31) >> 5;
		int[] z = ((int[])(object)Create(len));
		// NOTE: Use a fixed number of loop iterations
		for (int i = 0; i < len; ++i) {
			z[i] = x.IntValue();
			x = x.ShiftRight(32);
		}
		return (uint[])(object)(z);
	}

	public static ulong[] FromBigInteger64(int bits, BigInteger x) {
		if (x.Signum() < 0 || x.BitLength() > bits) {
			throw new System.ArgumentException();
		}
		int len = (bits + 63) >> 6;
		long[] z = ((long[])(object)Create64(len));
		// NOTE: Use a fixed number of loop iterations
		for (int i = 0; i < len; ++i) {
			z[i] = x.LongValue();
			x = x.ShiftRight(64);
		}
		return (ulong[])(object)(z);
	}

	public static uint GetBit(uint[] x, int bit) {
		int[] x_ = ((int[])(object)x);
		if (bit == 0) {
			return unchecked((uint)(x_[0] & 1));
		}
		int w = bit >> 5;
		if (w < 0 || w >= x_.Length) {
			return unchecked((uint)(0));
		}
		int b = bit & 31;
		return unchecked((uint)((x_[w] >>> b) & 1));
	}

	public static int GetBitLength(int len, int[] x) {
		for (int i = len - 1; i >= 0; --i) {
			int x_i = x[i];
			if (x_i != 0) {
				return i * Integers.Size + Integers.BitLength(x_i);
			}
		}
		return 0;
	}

	public static int GetBitLength(int len, uint[] x, int xOff) {
		int[] x_ = ((int[])(object)x);
		for (int i = len - 1; i >= 0; --i) {
			int x_i = x_[xOff + i];
			if (x_i != 0) {
				return i * Integers.Size + Integers.BitLength(x_i);
			}
		}
		return 0;
	}

	public static bool Gte(int len, uint[] x, uint[] y) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		for (int i = len - 1; i >= 0; --i) {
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

	public static bool Gte(int len, int[] x, int xOff, int[] y, int yOff) {
		for (int i = len - 1; i >= 0; --i) {
			int x_i = x[xOff + i] + Integer.MIN_VALUE;
			int y_i = y[yOff + i] + Integer.MIN_VALUE;
			if (x_i < y_i) {
				return false;
			}
			if (x_i > y_i) {
				return true;
			}
		}
		return true;
	}

	public static uint Inc(int len, uint[] z) {
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			if (++z_[i] != 0) {
				return unchecked((uint)(0));
			}
		}
		return unchecked((uint)(1));
	}

	public static uint Inc(int len, uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int i = 0;
		while (i < len) {
			int c = x_[i] + 1;
			z_[i] = c;
			++i;
			if (c != 0) {
				while (i < len) {
					z_[i] = x_[i];
					++i;
				}
				return unchecked((uint)(0));
			}
		}
		return unchecked((uint)(1));
	}

	public static uint IncAt(int len, uint[] z, int zPos) {
		int[] z_ = ((int[])(object)z);
		// assert zPos <= len;
		for (int i = zPos; i < len; ++i) {
			if (++z_[i] != 0) {
				return unchecked((uint)(0));
			}
		}
		return unchecked((uint)(1));
	}

	public static uint IncAt(int len, uint[] z, int zOff, int zPos) {
		int[] z_ = ((int[])(object)z);
		// assert zPos <= len;
		for (int i = zPos; i < len; ++i) {
			if (++z_[zOff + i] != 0) {
				return unchecked((uint)(0));
			}
		}
		return unchecked((uint)(1));
	}

	public static bool IsOne(int len, uint[] x) {
		int[] x_ = ((int[])(object)x);
		if (x_[0] != 1) {
			return false;
		}
		for (int i = 1; i < len; ++i) {
			if (x_[i] != 0) {
				return false;
			}
		}
		return true;
	}

	public static bool IsZero(int len, uint[] x) {
		int[] x_ = ((int[])(object)x);
		for (int i = 0; i < len; ++i) {
			if (x_[i] != 0) {
				return false;
			}
		}
		return true;
	}

	public static int LessThan(int len, uint[] x, uint[] y) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[i] & M) - (y_[i] & M);
			c >>= 32;
		}
		//        assert c == 0L || c == -1L;
		return (int)c;
	}

	public static int LessThan(int len, uint[] x, int xOff, uint[] y, int yOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[xOff + i] & M) - (y_[yOff + i] & M);
			c >>= 32;
		}
		//        assert c == 0L || c == -1L;
		return (int)c;
	}

	public static void Mul(int len, uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		zz_[len] = unchecked((int)(MulWord(len, unchecked((uint)(x_[0])), (uint[])(object)(y_), (uint[])(object)(zz_))));
		for (int i = 1; i < len; ++i) {
			zz_[i + len] = unchecked((int)(MulWordAddTo(len, unchecked((uint)(x_[i])), (uint[])(object)(y_), 0, (uint[])(object)(zz_), i)));
		}
	}

	public static void Mul(int len, uint[] x, int xOff, uint[] y, int yOff, uint[] zz, int zzOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		zz_[zzOff + len] = unchecked((int)(MulWord(len, unchecked((uint)(x_[xOff])), (uint[])(object)(y_), yOff, (uint[])(object)(zz_), zzOff)));
		for (int i = 1; i < len; ++i) {
			zz_[zzOff + i + len] = unchecked((int)(MulWordAddTo(len, unchecked((uint)(x_[xOff + i])), (uint[])(object)(y_), yOff, (uint[])(object)(zz_), zzOff + i)));
		}
	}

	public static void Mul(uint[] x, int xOff, int xLen, uint[] y, int yOff, int yLen, uint[] zz, int zzOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		zz_[zzOff + yLen] = unchecked((int)(MulWord(yLen, unchecked((uint)(x_[xOff])), (uint[])(object)(y_), yOff, (uint[])(object)(zz_), zzOff)));
		for (int i = 1; i < xLen; ++i) {
			zz_[zzOff + i + yLen] = unchecked((int)(MulWordAddTo(yLen, unchecked((uint)(x_[xOff + i])), (uint[])(object)(y_), yOff, (uint[])(object)(zz_), zzOff + i)));
		}
	}

	public static uint MulAddTo(int len, uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		long zc = 0;
		for (int i = 0; i < len; ++i) {
			zc += unchecked((int)(MulWordAddTo(len, unchecked((uint)(x_[i])), (uint[])(object)(y_), 0, (uint[])(object)(zz_), i))) & M;
			zc += zz_[i + len] & M;
			zz_[i + len] = (int)zc;
			zc >>>= 32;
		}
		return unchecked((uint)((int)zc));
	}

	public static uint MulAddTo(int len, uint[] x, int xOff, uint[] y, int yOff, uint[] zz, int zzOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		long zc = 0;
		for (int i = 0; i < len; ++i) {
			zc += unchecked((int)(MulWordAddTo(len, unchecked((uint)(x_[xOff + i])), (uint[])(object)(y_), yOff, (uint[])(object)(zz_), zzOff))) & M;
			zc += zz_[zzOff + len] & M;
			zz_[zzOff + len] = (int)zc;
			zc >>>= 32;
			++zzOff;
		}
		return unchecked((uint)((int)zc));
	}

	public static uint Mul31BothAdd(int len, uint a, uint[] x, uint b, uint[] y, uint[] z, int zOff) {
		int a_ = unchecked((int)(a));
		int[] x_ = ((int[])(object)x);
		int b_ = unchecked((int)(b));
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		long aVal = a_ & M;
		long bVal = b_ & M;
		int i = 0;
		do {
			c += aVal * (x_[i] & M) + bVal * (y_[i] & M) + (z_[zOff + i] & M);
			z_[zOff + i] = (int)c;
			c >>>= 32;
		} while (++i < len);
		return unchecked((uint)((int)c));
	}

	public static uint MulWord(int len, uint x, uint[] y, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		long xVal = x_ & M;
		int i = 0;
		do {
			c += xVal * (y_[i] & M);
			z_[i] = (int)c;
			c >>>= 32;
		} while (++i < len);
		return unchecked((uint)((int)c));
	}

	public static uint MulWord(int len, uint x, uint[] y, int yOff, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		long xVal = x_ & M;
		int i = 0;
		do {
			c += xVal * (y_[yOff + i] & M);
			z_[zOff + i] = (int)c;
			c >>>= 32;
		} while (++i < len);
		return unchecked((uint)((int)c));
	}

	public static uint MulWordAddTo(int len, uint x, uint[] y, int yOff, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		long xVal = x_ & M;
		int i = 0;
		do {
			c += xVal * (y_[yOff + i] & M) + (z_[zOff + i] & M);
			z_[zOff + i] = (int)c;
			c >>>= 32;
		} while (++i < len);
		return unchecked((uint)((int)c));
	}

	public static uint MulWordDwordAddAt(int len, uint x, ulong y, uint[] z, int zPos) {
		int x_ = unchecked((int)(x));
		long y_ = unchecked((long)(y));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 3);
		long c = 0;
		long xVal = x_ & M;
		c += xVal * (y_ & M) + (z_[zPos + 0] & M);
		z_[zPos + 0] = (int)c;
		c >>>= 32;
		c += xVal * (y_ >>> 32) + (z_[zPos + 1] & M);
		z_[zPos + 1] = (int)c;
		c >>>= 32;
		c += (z_[zPos + 2] & M);
		z_[zPos + 2] = (int)c;
		c >>>= 32;
		return unchecked((uint)(c == 0 ? 0 : unchecked((int)(IncAt(len, (uint[])(object)(z_), zPos + 3)))));
	}

	public static uint ShiftDownBit(int len, uint[] z, uint c) {
		int[] z_ = ((int[])(object)z);
		int c_ = unchecked((int)(c));
		int i = len;
		while (--i >= 0) {
			int next = z_[i];
			z_[i] = (next >>> 1) | (c_ << 31);
			c_ = next;
		}
		return unchecked((uint)(c_ << 31));
	}

	public static uint ShiftDownBit(int len, uint[] z, int zOff, uint c) {
		int[] z_ = ((int[])(object)z);
		int c_ = unchecked((int)(c));
		int i = len;
		while (--i >= 0) {
			int next = z_[zOff + i];
			z_[zOff + i] = (next >>> 1) | (c_ << 31);
			c_ = next;
		}
		return unchecked((uint)(c_ << 31));
	}

	public static uint ShiftDownBit(int len, uint[] x, uint c, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int c_ = unchecked((int)(c));
		int[] z_ = ((int[])(object)z);
		int i = len;
		while (--i >= 0) {
			int next = x_[i];
			z_[i] = (next >>> 1) | (c_ << 31);
			c_ = next;
		}
		return unchecked((uint)(c_ << 31));
	}

	public static uint ShiftDownBit(int len, uint[] x, int xOff, uint c, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int c_ = unchecked((int)(c));
		int[] z_ = ((int[])(object)z);
		int i = len;
		while (--i >= 0) {
			int next = x_[xOff + i];
			z_[zOff + i] = (next >>> 1) | (c_ << 31);
			c_ = next;
		}
		return unchecked((uint)(c_ << 31));
	}

	public static uint ShiftDownBits(int len, uint[] z, int bits, uint c) {
		int[] z_ = ((int[])(object)z);
		int c_ = unchecked((int)(c));
		//        assert bits > 0 && bits < 32;
		int i = len;
		while (--i >= 0) {
			int next = z_[i];
			z_[i] = (next >>> bits) | (c_ << -bits);
			c_ = next;
		}
		return unchecked((uint)(c_ << -bits));
	}

	public static uint ShiftDownBits(int len, uint[] z, int zOff, int bits, uint c) {
		int[] z_ = ((int[])(object)z);
		int c_ = unchecked((int)(c));
		//        assert bits > 0 && bits < 32;
		int i = len;
		while (--i >= 0) {
			int next = z_[zOff + i];
			z_[zOff + i] = (next >>> bits) | (c_ << -bits);
			c_ = next;
		}
		return unchecked((uint)(c_ << -bits));
	}

	public static uint ShiftDownBits(int len, uint[] x, int bits, uint c, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int c_ = unchecked((int)(c));
		int[] z_ = ((int[])(object)z);
		//        assert bits > 0 && bits < 32;
		int i = len;
		while (--i >= 0) {
			int next = x_[i];
			z_[i] = (next >>> bits) | (c_ << -bits);
			c_ = next;
		}
		return unchecked((uint)(c_ << -bits));
	}

	public static uint ShiftDownBits(int len, uint[] x, int xOff, int bits, uint c, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int c_ = unchecked((int)(c));
		int[] z_ = ((int[])(object)z);
		//        assert bits > 0 && bits < 32;
		int i = len;
		while (--i >= 0) {
			int next = x_[xOff + i];
			z_[zOff + i] = (next >>> bits) | (c_ << -bits);
			c_ = next;
		}
		return unchecked((uint)(c_ << -bits));
	}

	public static uint ShiftDownWord(int len, uint[] z, uint c) {
		int[] z_ = ((int[])(object)z);
		int c_ = unchecked((int)(c));
		int i = len;
		while (--i >= 0) {
			int next = z_[i];
			z_[i] = c_;
			c_ = next;
		}
		return unchecked((uint)(c_));
	}

	public static uint ShiftUpBit(int len, uint[] z, uint c) {
		int[] z_ = ((int[])(object)z);
		int c_ = unchecked((int)(c));
		for (int i = 0; i < len; ++i) {
			int next = z_[i];
			z_[i] = (next << 1) | (c_ >>> 31);
			c_ = next;
		}
		return unchecked((uint)(c_ >>> 31));
	}

	public static uint ShiftUpBit(int len, uint[] z, int zOff, uint c) {
		int[] z_ = ((int[])(object)z);
		int c_ = unchecked((int)(c));
		for (int i = 0; i < len; ++i) {
			int next = z_[zOff + i];
			z_[zOff + i] = (next << 1) | (c_ >>> 31);
			c_ = next;
		}
		return unchecked((uint)(c_ >>> 31));
	}

	public static uint ShiftUpBit(int len, uint[] x, uint c, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int c_ = unchecked((int)(c));
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			int next = x_[i];
			z_[i] = (next << 1) | (c_ >>> 31);
			c_ = next;
		}
		return unchecked((uint)(c_ >>> 31));
	}

	public static uint ShiftUpBit(int len, uint[] x, int xOff, uint c, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int c_ = unchecked((int)(c));
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			int next = x_[xOff + i];
			z_[zOff + i] = (next << 1) | (c_ >>> 31);
			c_ = next;
		}
		return unchecked((uint)(c_ >>> 31));
	}

	public static ulong ShiftUpBit64(int len, ulong[] x, int xOff, ulong c, ulong[] z, int zOff) {
		long[] x_ = ((long[])(object)x);
		long c_ = unchecked((long)(c));
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			long next = x_[xOff + i];
			z_[zOff + i] = (next << 1) | (c_ >>> 63);
			c_ = next;
		}
		return unchecked((ulong)(c_ >>> 63));
	}

	public static uint ShiftUpBits(int len, uint[] z, int bits, uint c) {
		int[] z_ = ((int[])(object)z);
		int c_ = unchecked((int)(c));
		//        assert bits > 0 && bits < 32;
		for (int i = 0; i < len; ++i) {
			int next = z_[i];
			z_[i] = (next << bits) | (c_ >>> -bits);
			c_ = next;
		}
		return unchecked((uint)(c_ >>> -bits));
	}

	public static uint ShiftUpBits(int len, uint[] z, int zOff, int bits, uint c) {
		int[] z_ = ((int[])(object)z);
		int c_ = unchecked((int)(c));
		//        assert bits > 0 && bits < 32;
		for (int i = 0; i < len; ++i) {
			int next = z_[zOff + i];
			z_[zOff + i] = (next << bits) | (c_ >>> -bits);
			c_ = next;
		}
		return unchecked((uint)(c_ >>> -bits));
	}

	public static ulong ShiftUpBits64(int len, ulong[] z, int zOff, int bits, ulong c) {
		long[] z_ = ((long[])(object)z);
		long c_ = unchecked((long)(c));
		//        assert bits > 0 && bits < 64;
		for (int i = 0; i < len; ++i) {
			long next = z_[zOff + i];
			z_[zOff + i] = (next << bits) | (c_ >>> -bits);
			c_ = next;
		}
		return unchecked((ulong)(c_ >>> -bits));
	}

	public static uint ShiftUpBits(int len, uint[] x, int bits, uint c, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int c_ = unchecked((int)(c));
		int[] z_ = ((int[])(object)z);
		//        assert bits > 0 && bits < 32;
		for (int i = 0; i < len; ++i) {
			int next = x_[i];
			z_[i] = (next << bits) | (c_ >>> -bits);
			c_ = next;
		}
		return unchecked((uint)(c_ >>> -bits));
	}

	public static uint ShiftUpBits(int len, uint[] x, int xOff, int bits, uint c, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int c_ = unchecked((int)(c));
		int[] z_ = ((int[])(object)z);
		//        assert bits > 0 && bits < 32;
		for (int i = 0; i < len; ++i) {
			int next = x_[xOff + i];
			z_[zOff + i] = (next << bits) | (c_ >>> -bits);
			c_ = next;
		}
		return unchecked((uint)(c_ >>> -bits));
	}

	public static ulong ShiftUpBits64(int len, ulong[] x, int xOff, int bits, ulong c, ulong[] z, int zOff) {
		long[] x_ = ((long[])(object)x);
		long c_ = unchecked((long)(c));
		long[] z_ = ((long[])(object)z);
		//        assert bits > 0 && bits < 64;
		for (int i = 0; i < len; ++i) {
			long next = x_[xOff + i];
			z_[zOff + i] = (next << bits) | (c_ >>> -bits);
			c_ = next;
		}
		return unchecked((ulong)(c_ >>> -bits));
	}

	public static void Square(int len, uint[] x, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] zz_ = ((int[])(object)zz);
		int extLen = len << 1;
		int c = 0;
		int j = len;
		int k = extLen;
		do {
			long xVal = (x_[--j] & M);
			long p = xVal * xVal;
			zz_[--k] = (c << 31) | (int)(p >>> 33);
			zz_[--k] = (int)(p >>> 1);
			c = (int)p;
		} while (j > 0);
		long d = 0L;
		int zzPos = 2;
		for (int i = 1; i < len; ++i) {
			d += unchecked((int)(SquareWordAddTo((uint[])(object)(x_), i, (uint[])(object)(zz_)))) & M;
			d += zz_[zzPos] & M;
			zz_[zzPos++] = (int)d;
			d >>>= 32;
			d += zz_[zzPos] & M;
			zz_[zzPos++] = (int)d;
			d >>>= 32;
		}
		//        assert 0L == d;
		ShiftUpBit(extLen, (uint[])(object)(zz_), unchecked((uint)(x_[0] << 31)));
	}

	public static void Square(int len, uint[] x, int xOff, uint[] zz, int zzOff) {
		int[] x_ = ((int[])(object)x);
		int[] zz_ = ((int[])(object)zz);
		int extLen = len << 1;
		int c = 0;
		int j = len;
		int k = extLen;
		do {
			long xVal = (x_[xOff + --j] & M);
			long p = xVal * xVal;
			zz_[zzOff + --k] = (c << 31) | (int)(p >>> 33);
			zz_[zzOff + --k] = (int)(p >>> 1);
			c = (int)p;
		} while (j > 0);
		long d = 0L;
		int zzPos = zzOff + 2;
		for (int i = 1; i < len; ++i) {
			d += unchecked((int)(SquareWordAddTo((uint[])(object)(x_), xOff, i, (uint[])(object)(zz_), zzOff))) & M;
			d += zz_[zzPos] & M;
			zz_[zzPos++] = (int)d;
			d >>>= 32;
			d += zz_[zzPos] & M;
			zz_[zzPos++] = (int)d;
			d >>>= 32;
		}
		//        assert 0L == d;
		ShiftUpBit(extLen, (uint[])(object)(zz_), zzOff, unchecked((uint)(x_[xOff] << 31)));
	}

	public static uint SquareWordAddTo(uint[] x, int xPos, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		long xVal = x_[xPos] & M;
		int i = 0;
		do {
			c += xVal * (x_[i] & M) + (z_[xPos + i] & M);
			z_[xPos + i] = (int)c;
			c >>>= 32;
		} while (++i < xPos);
		return unchecked((uint)((int)c));
	}

	public static uint SquareWordAddTo(uint[] x, int xOff, int xPos, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		long xVal = x_[xOff + xPos] & M;
		int i = 0;
		do {
			c += xVal * (x_[xOff + i] & M) + (z_[xPos + zOff] & M);
			z_[xPos + zOff] = (int)c;
			c >>>= 32;
			++zOff;
		} while (++i < xPos);
		return unchecked((uint)((int)c));
	}

	public static int Sub(int len, uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[i] & M) - (y_[i] & M);
			z_[i] = (int)c;
			c >>= 32;
		}
		return (int)c;
	}

	public static int Sub(int len, uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (x_[xOff + i] & M) - (y_[yOff + i] & M);
			z_[zOff + i] = (int)c;
			c >>= 32;
		}
		return (int)c;
	}

	public static int Sub33At(int len, uint x, uint[] z, int zPos) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 2);
		long c = (z_[zPos + 0] & M) - (x_ & M);
		z_[zPos + 0] = (int)c;
		c >>= 32;
		c += (z_[zPos + 1] & M) - 1;
		z_[zPos + 1] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), zPos + 2);
	}

	public static int Sub33At(int len, uint x, uint[] z, int zOff, int zPos) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 2);
		long c = (z_[zOff + zPos] & M) - (x_ & M);
		z_[zOff + zPos] = (int)c;
		c >>= 32;
		c += (z_[zOff + zPos + 1] & M) - 1;
		z_[zOff + zPos + 1] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), zOff, zPos + 2);
	}

	public static int Sub33From(int len, uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long c = (z_[0] & M) - (x_ & M);
		z_[0] = (int)c;
		c >>= 32;
		c += (z_[1] & M) - 1;
		z_[1] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), 2);
	}

	public static int Sub33From(int len, uint x, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long c = (z_[zOff + 0] & M) - (x_ & M);
		z_[zOff + 0] = (int)c;
		c >>= 32;
		c += (z_[zOff + 1] & M) - 1;
		z_[zOff + 1] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), zOff, 2);
	}

	public static int SubBothFrom(int len, uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (z_[i] & M) - (x_[i] & M) - (y_[i] & M);
			z_[i] = (int)c;
			c >>= 32;
		}
		return (int)c;
	}

	public static int SubBothFrom(int len, uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (z_[zOff + i] & M) - (x_[xOff + i] & M) - (y_[yOff + i] & M);
			z_[zOff + i] = (int)c;
			c >>= 32;
		}
		return (int)c;
	}

	public static int SubDWordAt(int len, ulong x, uint[] z, int zPos) {
		long x_ = unchecked((long)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 2);
		long c = (z_[zPos + 0] & M) - (x_ & M);
		z_[zPos + 0] = (int)c;
		c >>= 32;
		c += (z_[zPos + 1] & M) - (x_ >>> 32);
		z_[zPos + 1] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), zPos + 2);
	}

	public static int SubDWordAt(int len, ulong x, uint[] z, int zOff, int zPos) {
		long x_ = unchecked((long)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 2);
		long c = (z_[zOff + zPos] & M) - (x_ & M);
		z_[zOff + zPos] = (int)c;
		c >>= 32;
		c += (z_[zOff + zPos + 1] & M) - (x_ >>> 32);
		z_[zOff + zPos + 1] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), zOff, zPos + 2);
	}

	public static int SubDWordFrom(int len, ulong x, uint[] z) {
		long x_ = unchecked((long)(x));
		int[] z_ = ((int[])(object)z);
		long c = (z_[0] & M) - (x_ & M);
		z_[0] = (int)c;
		c >>= 32;
		c += (z_[1] & M) - (x_ >>> 32);
		z_[1] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), 2);
	}

	public static int SubDWordFrom(int len, ulong x, uint[] z, int zOff) {
		long x_ = unchecked((long)(x));
		int[] z_ = ((int[])(object)z);
		long c = (z_[zOff + 0] & M) - (x_ & M);
		z_[zOff + 0] = (int)c;
		c >>= 32;
		c += (z_[zOff + 1] & M) - (x_ >>> 32);
		z_[zOff + 1] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), zOff, 2);
	}

	public static int SubFrom(int len, uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (z_[i] & M) - (x_[i] & M);
			z_[i] = (int)c;
			c >>= 32;
		}
		return (int)c;
	}

	public static int SubFrom(int len, uint[] x, int xOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		long c = 0;
		for (int i = 0; i < len; ++i) {
			c += (z_[zOff + i] & M) - (x_[xOff + i] & M);
			z_[zOff + i] = (int)c;
			c >>= 32;
		}
		return (int)c;
	}

	public static int SubWordAt(int len, uint x, uint[] z, int zPos) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 1);
		long c = (z_[zPos] & M) - (x_ & M);
		z_[zPos] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), zPos + 1);
	}

	public static int SubWordAt(int len, uint x, uint[] z, int zOff, int zPos) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		// assert zPos <= (len - 1);
		long c = (z_[zOff + zPos] & M) - (x_ & M);
		z_[zOff + zPos] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), zOff, zPos + 1);
	}

	public static int SubWordFrom(int len, uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long c = (z_[0] & M) - (x_ & M);
		z_[0] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), 1);
	}

	public static int SubWordFrom(int len, uint x, uint[] z, int zOff) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long c = (z_[zOff + 0] & M) - (x_ & M);
		z_[zOff + 0] = (int)c;
		c >>= 32;
		return c == 0 ? 0 : DecAt(len, (uint[])(object)(z_), zOff, 1);
	}

	public static BigInteger ToBigInteger(int len, uint[] x) {
		int[] x_ = ((int[])(object)x);
		byte[] bs = new byte[len << 2];
		for (int i = 0; i < len; ++i) {
			int x_i = x_[i];
			if (x_i != 0) {
				Pack.IntToBigEndian(x_i, bs, (len - 1 - i) << 2);
			}
		}
		return new BigInteger(1, bs);
	}

	public static void Xor(int len, uint[] x, uint y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int y_ = unchecked((int)(y));
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[i] = x_[i] ^ y_;
		}
	}

	public static void Xor(int len, uint[] x, int xOff, uint y, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int y_ = unchecked((int)(y));
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[zOff + i] = x_[xOff + i] ^ y_;
		}
	}

	public static void Xor(int len, uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[i] = x_[i] ^ y_[i];
		}
	}

	public static void Xor(int len, uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[zOff + i] = x_[xOff + i] ^ y_[yOff + i];
		}
	}

	public static void Xor64(int len, ulong[] x, ulong y, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long y_ = unchecked((long)(y));
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[i] = x_[i] ^ y_;
		}
	}

	public static void Xor64(int len, ulong[] x, int xOff, ulong y, ulong[] z, int zOff) {
		long[] x_ = ((long[])(object)x);
		long y_ = unchecked((long)(y));
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[zOff + i] = x_[xOff + i] ^ y_;
		}
	}

	public static void Xor64(int len, ulong[] x, ulong[] y, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] y_ = ((long[])(object)y);
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[i] = x_[i] ^ y_[i];
		}
	}

	public static void Xor64(int len, ulong[] x, int xOff, ulong[] y, int yOff, ulong[] z, int zOff) {
		long[] x_ = ((long[])(object)x);
		long[] y_ = ((long[])(object)y);
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[zOff + i] = x_[xOff + i] ^ y_[yOff + i];
		}
	}

	public static void XorBothTo(int len, uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[i] ^= x_[i] ^ y_[i];
		}
	}

	public static void XorBothTo(int len, uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[zOff + i] ^= x_[xOff + i] ^ y_[yOff + i];
		}
	}

	public static void XorBothTo64(int len, ulong[] x, ulong[] y, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] y_ = ((long[])(object)y);
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[i] ^= x_[i] ^ y_[i];
		}
	}

	public static void XorBothTo64(int len, ulong[] x, int xOff, ulong[] y, int yOff, ulong[] z, int zOff) {
		long[] x_ = ((long[])(object)x);
		long[] y_ = ((long[])(object)y);
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[zOff + i] ^= x_[xOff + i] ^ y_[yOff + i];
		}
	}

	public static void XorTo(int len, uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[i] ^= x_[i];
		}
	}

	public static void XorTo(int len, uint[] x, int xOff, uint[] z, int zOff) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[zOff + i] ^= x_[xOff + i];
		}
	}

	public static void XorTo64(int len, ulong[] x, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[i] ^= x_[i];
		}
	}

	public static void XorTo64(int len, ulong[] x, int xOff, ulong[] z, int zOff) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[zOff + i] ^= x_[xOff + i];
		}
	}

	public static void XorToEachOther(int len, uint[] u, uint[] v) {
		int[] u_ = ((int[])(object)u);
		int[] v_ = ((int[])(object)v);
		for (int i = 0; i < len; ++i) {
			int t = u_[i] ^ v_[i];
			u_[i] = t;
			v_[i] = t;
		}
	}

	public static void XorToEachOther(int len, uint[] u, int uOff, uint[] v, int vOff) {
		int[] u_ = ((int[])(object)u);
		int[] v_ = ((int[])(object)v);
		for (int i = 0; i < len; ++i) {
			int t = u_[uOff + i] ^ v_[vOff + i];
			u_[uOff + i] = t;
			v_[vOff + i] = t;
		}
	}

	public static void XorToEachOther64(int len, ulong[] u, ulong[] v) {
		long[] u_ = ((long[])(object)u);
		long[] v_ = ((long[])(object)v);
		for (int i = 0; i < len; ++i) {
			long t = u_[i] ^ v_[i];
			u_[i] = t;
			v_[i] = t;
		}
	}

	public static void XorToEachOther64(int len, ulong[] u, int uOff, ulong[] v, int vOff) {
		long[] u_ = ((long[])(object)u);
		long[] v_ = ((long[])(object)v);
		for (int i = 0; i < len; ++i) {
			long t = u_[uOff + i] ^ v_[vOff + i];
			u_[uOff + i] = t;
			v_[vOff + i] = t;
		}
	}

	public static void Zero(int len, uint[] z) {
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[i] = 0;
		}
	}

	public static void Zero(int len, uint[] z, int zOff) {
		int[] z_ = ((int[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[zOff + i] = 0;
		}
	}

	public static void Zero64(int len, ulong[] z) {
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[i] = 0L;
		}
	}

	public static void Zero64(int len, ulong[] z, int zOff) {
		long[] z_ = ((long[])(object)z);
		for (int i = 0; i < len; ++i) {
			z_[zOff + i] = 0L;
		}
	}
}
