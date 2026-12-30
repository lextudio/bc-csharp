namespace Org.BouncyCastle.Math.Raw;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public abstract partial class Nat448 {
	public static void Copy64(ulong[] x, ulong[] z) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		z_[0] = x_[0];
		z_[1] = x_[1];
		z_[2] = x_[2];
		z_[3] = x_[3];
		z_[4] = x_[4];
		z_[5] = x_[5];
		z_[6] = x_[6];
	}

	public static void Copy64(ulong[] x, int xOff, ulong[] z, int zOff) {
		long[] x_ = ((long[])(object)x);
		long[] z_ = ((long[])(object)z);
		z_[zOff + 0] = x_[xOff + 0];
		z_[zOff + 1] = x_[xOff + 1];
		z_[zOff + 2] = x_[xOff + 2];
		z_[zOff + 3] = x_[xOff + 3];
		z_[zOff + 4] = x_[xOff + 4];
		z_[zOff + 5] = x_[xOff + 5];
		z_[zOff + 6] = x_[xOff + 6];
	}

	public static ulong[] Create64() {
		return (ulong[])(object)(new long[7]);
	}

	public static ulong[] CreateExt64() {
		return (ulong[])(object)(new long[14]);
	}

	public static bool Eq64(ulong[] x, ulong[] y) {
		long[] x_ = ((long[])(object)x);
		long[] y_ = ((long[])(object)y);
		for (int i = 6; i >= 0; --i) {
			if (x_[i] != y_[i]) {
				return false;
			}
		}
		return true;
	}

	public static long[] FromBigInteger64(BigInteger x) {
		if (x.Signum() < 0 || x.BitLength() > 448) {
			throw new System.ArgumentException();
		}
		long[] z = ((long[])(object)Create64());
		// NOTE: Use a fixed number of loop iterations
		for (int i = 0; i < 7; ++i) {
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
		for (int i = 1; i < 7; ++i) {
			if (x_[i] != 0L) {
				return false;
			}
		}
		return true;
	}

	public static bool IsZero64(long[] x) {
		for (int i = 0; i < 7; ++i) {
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
		Nat224.Mul((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(zz_));
		Nat224.Mul((uint[])(object)(x_), 7, (uint[])(object)(y_), 7, (uint[])(object)(zz_), 14);
		int c21 = unchecked((int)(Nat224.AddToEachOther((uint[])(object)(zz_), 7, (uint[])(object)(zz_), 14)));
		int c14 = c21 + unchecked((int)(Nat224.AddTo((uint[])(object)(zz_), 0, (uint[])(object)(zz_), 7, unchecked((uint)(0)))));
		c21 += unchecked((int)(Nat224.AddTo((uint[])(object)(zz_), 21, (uint[])(object)(zz_), 14, unchecked((uint)(c14)))));
		int[] dx = ((int[])(object)Nat224.Create());
		int[] dy = ((int[])(object)Nat224.Create());
		bool neg = Nat224.Diff((uint[])(object)(x_), 7, (uint[])(object)(x_), 0, (uint[])(object)(dx), 0) != Nat224.Diff((uint[])(object)(y_), 7, (uint[])(object)(y_), 0, (uint[])(object)(dy), 0);
		int[] tt = ((int[])(object)Nat224.CreateExt());
		Nat224.Mul((uint[])(object)(dx), (uint[])(object)(dy), (uint[])(object)(tt));
		c21 += neg ? unchecked((int)(Nat.AddTo(14, (uint[])(object)(tt), 0, (uint[])(object)(zz_), 7))) : Nat.SubFrom(14, (uint[])(object)(tt), 0, (uint[])(object)(zz_), 7);
		Nat.AddWordAt(28, unchecked((uint)(c21)), (uint[])(object)(zz_), 21);
	}

	public static void Square(uint[] x, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] zz_ = ((int[])(object)zz);
		Nat224.Square((uint[])(object)(x_), (uint[])(object)(zz_));
		Nat224.Square((uint[])(object)(x_), 7, (uint[])(object)(zz_), 14);
		int c21 = unchecked((int)(Nat224.AddToEachOther((uint[])(object)(zz_), 7, (uint[])(object)(zz_), 14)));
		int c14 = c21 + unchecked((int)(Nat224.AddTo((uint[])(object)(zz_), 0, (uint[])(object)(zz_), 7, unchecked((uint)(0)))));
		c21 += unchecked((int)(Nat224.AddTo((uint[])(object)(zz_), 21, (uint[])(object)(zz_), 14, unchecked((uint)(c14)))));
		int[] dx = ((int[])(object)Nat224.Create());
		Nat224.Diff((uint[])(object)(x_), 7, (uint[])(object)(x_), 0, (uint[])(object)(dx), 0);
		int[] tt = ((int[])(object)Nat224.CreateExt());
		Nat224.Square((uint[])(object)(dx), (uint[])(object)(tt));
		c21 += Nat.SubFrom(14, (uint[])(object)(tt), 0, (uint[])(object)(zz_), 7);
		Nat.AddWordAt(28, unchecked((uint)(c21)), (uint[])(object)(zz_), 21);
	}

	public static BigInteger ToBigInteger64(ulong[] x) {
		long[] x_ = ((long[])(object)x);
		byte[] bs = new byte[56];
		for (int i = 0; i < 7; ++i) {
			long x_i = x_[i];
			if (x_i != 0L) {
				Pack.LongToBigEndian(x_i, bs, (6 - i) << 3);
			}
		}
		return new BigInteger(1, bs);
	}
}
