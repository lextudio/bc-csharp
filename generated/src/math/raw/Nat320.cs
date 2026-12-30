namespace Org.BouncyCastle.Math.Raw;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public abstract partial class Nat320 {
	public static void Copy64(ulong[] x, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		z_[0] = x_[0];
		z_[1] = x_[1];
		z_[2] = x_[2];
		z_[3] = x_[3];
		z_[4] = x_[4];
	}

	public static void Copy64(ulong[] x, int xOff, ulong[] z, int zOff) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		z_[zOff + 0] = x_[xOff + 0];
		z_[zOff + 1] = x_[xOff + 1];
		z_[zOff + 2] = x_[xOff + 2];
		z_[zOff + 3] = x_[xOff + 3];
		z_[zOff + 4] = x_[xOff + 4];
	}

	public static ulong[] Create64() {
		return (ulong[])(object)(new long[5]);
	}

	public static ulong[] CreateExt64() {
		return (ulong[])(object)(new long[10]);
	}

	public static bool Eq64(ulong[] x, ulong[] y) {
		long[] x_ = ((long[])(object)x);
		long[] y_ = ((long[])(object)y);
		for (int i = 4; i >= 0; --i) {
			if (x_[i] != y_[i]) {
				return false;
			}
		}
		return true;
	}

	public static long[] FromBigInteger64(BigInteger x) {
		if (x.Signum() < 0 || x.BitLength() > 320) {
			throw new System.ArgumentException();
		}
		long[] z = ((long[])(object)Create64());
		// NOTE: Use a fixed number of loop iterations
		for (int i = 0; i < 5; ++i) {
			z[i] = x.LongValue();
			x = x.ShiftRight(64);
		}
		return z;
	}

	public static bool IsOne64(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		if (x_[0] != 1L) {
			return false;
		}
		for (int i = 1; i < 5; ++i) {
			if (x_[i] != 0L) {
				return false;
			}
		}
		return true;
	}

	public static bool IsZero64(long[] x) {
		for (int i = 0; i < 5; ++i) {
			if (x[i] != 0L) {
				return false;
			}
		}
		return true;
	}

	public static BigInteger ToBigInteger64(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		byte[] bs = new byte[40];
		for (int i = 0; i < 5; ++i) {
			long x_i = x_[i];
			if (x_i != 0L) {
				Pack.LongToBigEndian(x_i, bs, (4 - i) << 3);
			}
		}
		return new BigInteger(1, bs);
	}
}
