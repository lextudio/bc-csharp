namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat128 = Org.BouncyCastle.Math.Raw.Nat128;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SecP128R1Field {
	private const long M = 0xFFFFFFFFL;

	// 2^128 - 2^97 - 1
	internal static readonly int[] P = new int[] { unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFD) };

	private static readonly int[] PExt = new int[] { 0x00000001, 0x00000000, 0x00000000, 0x00000004, unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), 0x00000003, unchecked((int)0xFFFFFFFC) };

	private static readonly int[] PExtInv = new int[] { unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFB), 0x00000001, 0x00000000, unchecked((int)0xFFFFFFFC), 0x00000003 };

	private const int P3s1 = unchecked((int)0xFFFFFFFD) >>> 1;

	private const int PExt7s1 = unchecked((int)0xFFFFFFFC) >>> 1;

	public static void Add(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat128.Add((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_))));
		if (c != 0 || ((z_[3] >>> 1) >= P3s1 && Nat128.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static void AddExt(uint[] xx, uint[] yy, uint[] zz) {
		int[] xx_ = ((int[])(object)xx);
		int[] yy_ = ((int[])(object)yy);
		int[] zz_ = ((int[])(object)zz);
		int c = unchecked((int)(Nat256.Add((uint[])(object)(xx_), (uint[])(object)(yy_), (uint[])(object)(zz_))));
		if (c != 0 || ((zz_[7] >>> 1) >= PExt7s1 && Nat256.Gte((uint[])(object)(zz_), (uint[])(object)(PExt)))) {
			Nat.AddTo(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_));
		}
	}

	public static void AddOne(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.Inc(4, (uint[])(object)(x_), (uint[])(object)(z_))));
		if (c != 0 || ((z_[3] >>> 1) >= P3s1 && Nat128.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static uint[] FromBigInteger(BigInteger x) {
		int[] z = Nat128.FromBigInteger(x);
		if ((z[3] >>> 1) >= P3s1 && Nat128.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			Nat128.SubFrom((uint[])(object)(P), (uint[])(object)(z));
		}
		return (uint[])(object)(z);
	}

	public static void Half(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if ((x_[0] & 1) == 0) {
			Nat.ShiftDownBit(4, (uint[])(object)(x_), unchecked((uint)(0)), (uint[])(object)(z_));
		}
		else {
			int c = unchecked((int)(Nat128.Add((uint[])(object)(x_), (uint[])(object)(P), (uint[])(object)(z_))));
			Nat.ShiftDownBit(4, (uint[])(object)(z_), unchecked((uint)(c)));
		}
	}

	public static void Inv(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		Mod.CheckedModOddInverse(P, x_, z_);
	}

	public static int IsZero(uint[] x) {
		int[] x_ = ((int[])(object)x);
		return Nat.EqualToZero(4, x_);
	}

	public static void Multiply(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat128.CreateExt());
		Nat128.Mul((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void MultiplyAddToExt(uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		int c = unchecked((int)(Nat128.MulAddTo((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(zz_))));
		if (c != 0 || ((zz_[7] >>> 1) >= PExt7s1 && Nat256.Gte((uint[])(object)(zz_), (uint[])(object)(PExt)))) {
			Nat.AddTo(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_));
		}
	}

	public static void Negate(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if (0 != IsZero((uint[])(object)(x_))) {
			Nat128.Sub((uint[])(object)(P), (uint[])(object)(P), (uint[])(object)(z_));
		}
		else {
			Nat128.Sub((uint[])(object)(P), (uint[])(object)(x_), (uint[])(object)(z_));
		}
	}

	public static void Random(SecureRandom r, uint[] z) {
		int[] z_ = ((int[])(object)z);
		byte[] bb = new byte[4 * 4];
		do {
			r.NextBytes(bb);
			Pack.LittleEndianToInt(bb, 0, z_, 0, 4);
		} while (0 == Nat.LessThan(4, (uint[])(object)(z_), (uint[])(object)(P)));
	}

	public static void RandomMult(SecureRandom r, uint[] z) {
		int[] z_ = ((int[])(object)z);
		do {
			Random(r, (uint[])(object)(z_));
		} while (0 != IsZero((uint[])(object)(z_)));
	}

	public static void Reduce(uint[] xx, uint[] z) {
		int[] xx_ = ((int[])(object)xx);
		int[] z_ = ((int[])(object)z);
		long x0 = xx_[0] & M;
		long x1 = xx_[1] & M;
		long x2 = xx_[2] & M;
		long x3 = xx_[3] & M;
		long x4 = xx_[4] & M;
		long x5 = xx_[5] & M;
		long x6 = xx_[6] & M;
		long x7 = xx_[7] & M;
		x3 += x7;
		x6 += (x7 << 1);
		x2 += x6;
		x5 += (x6 << 1);
		x1 += x5;
		x4 += (x5 << 1);
		x0 += x4;
		x3 += (x4 << 1);
		z_[0] = (int)x0;
		x1 += (x0 >>> 32);
		z_[1] = (int)x1;
		x2 += (x1 >>> 32);
		z_[2] = (int)x2;
		x3 += (x2 >>> 32);
		z_[3] = (int)x3;
		Reduce32(unchecked((uint)((int)(x3 >>> 32))), (uint[])(object)(z_));
	}

	public static void Reduce32(uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		while (x_ != 0) {
			long c;
			long x4 = x_ & M;
			c = (z_[0] & M) + x4;
			z_[0] = (int)c;
			c >>= 32;
			if (c != 0) {
				c += (z_[1] & M);
				z_[1] = (int)c;
				c >>= 32;
				c += (z_[2] & M);
				z_[2] = (int)c;
				c >>= 32;
			}
			c += (z_[3] & M) + (x4 << 1);
			z_[3] = (int)c;
			c >>= 32;
			//            assert c >= 0 && c <= 2;
			x_ = (int)c;
		}
		if ((z_[3] >>> 1) >= P3s1 && Nat128.Gte((uint[])(object)(z_), (uint[])(object)(P))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static void Square(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat128.CreateExt());
		Nat128.Square((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void SquareN(uint[] x, int n, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		//        assert n > 0;
		int[] tt = ((int[])(object)Nat128.CreateExt());
		Nat128.Square((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		while (--n > 0) {
			Nat128.Square((uint[])(object)(z_), (uint[])(object)(tt));
			Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		}
	}

	public static void Subtract(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = Nat128.Sub((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_));
		if (c != 0) {
			SubPInvFrom((uint[])(object)(z_));
		}
	}

	public static void SubtractExt(uint[] xx, uint[] yy, uint[] zz) {
		int[] xx_ = ((int[])(object)xx);
		int[] yy_ = ((int[])(object)yy);
		int[] zz_ = ((int[])(object)zz);
		int c = Nat.Sub(10, (uint[])(object)(xx_), (uint[])(object)(yy_), (uint[])(object)(zz_));
		if (c != 0) {
			Nat.SubFrom(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_));
		}
	}

	public static void Twice(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.ShiftUpBit(4, (uint[])(object)(x_), unchecked((uint)(0)), (uint[])(object)(z_))));
		if (c != 0 || ((z_[3] >>> 1) >= P3s1 && Nat128.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	private static void AddPInvTo(uint[] z) {
		int[] z_ = ((int[])(object)z);
		long c = (z_[0] & M) + 1;
		z_[0] = (int)c;
		c >>= 32;
		if (c != 0) {
			c += (z_[1] & M);
			z_[1] = (int)c;
			c >>= 32;
			c += (z_[2] & M);
			z_[2] = (int)c;
			c >>= 32;
		}
		c += (z_[3] & M) + 2;
		z_[3] = (int)c;
	}

	private static void SubPInvFrom(uint[] z) {
		int[] z_ = ((int[])(object)z);
		long c = (z_[0] & M) - 1;
		z_[0] = (int)c;
		c >>= 32;
		if (c != 0) {
			c += (z_[1] & M);
			z_[1] = (int)c;
			c >>= 32;
			c += (z_[2] & M);
			z_[2] = (int)c;
			c >>= 32;
		}
		c += (z_[3] & M) - 2;
		z_[3] = (int)c;
	}
}
