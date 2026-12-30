namespace Org.BouncyCastle.Math.EC.Custom.GM;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SM2P256V1Field {
	private const long M = 0xFFFFFFFFL;

	// 2^256 - 2^224 - 2^96 + 2^64 - 1
	internal static readonly int[] P = new int[] { unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x00000000, unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFE) };

	private static readonly int[] PExt = new int[] { 1, 0x00000000, unchecked((int)0xFFFFFFFE), 0x00000001, 0x00000001, unchecked((int)0xFFFFFFFE), 0x00000000, 0x00000002, unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFD), 0x00000003, unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x00000000, unchecked((int)0xFFFFFFFE) };

	private const int P7s1 = unchecked((int)0xFFFFFFFE) >>> 1;

	private const int PExt15s1 = unchecked((int)0xFFFFFFFE) >>> 1;

	public static void Add(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat256.Add((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_))));
		if (c != 0 || ((z_[7] >>> 1) >= P7s1 && Nat256.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static void AddExt(uint[] xx, uint[] yy, uint[] zz) {
		int[] xx_ = ((int[])(object)xx);
		int[] yy_ = ((int[])(object)yy);
		int[] zz_ = ((int[])(object)zz);
		int c = unchecked((int)(Nat.Add(16, (uint[])(object)(xx_), (uint[])(object)(yy_), (uint[])(object)(zz_))));
		if (c != 0 || ((zz_[15] >>> 1) >= PExt15s1 && Nat.Gte(16, (uint[])(object)(zz_), (uint[])(object)(PExt)))) {
			Nat.SubFrom(16, (uint[])(object)(PExt), (uint[])(object)(zz_));
		}
	}

	public static void AddOne(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.Inc(8, (uint[])(object)(x_), (uint[])(object)(z_))));
		if (c != 0 || ((z_[7] >>> 1) >= P7s1 && Nat256.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static uint[] FromBigInteger(BigInteger x) {
		int[] z = Nat256.FromBigInteger(x);
		if ((z[7] >>> 1) >= P7s1 && Nat256.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			Nat256.SubFrom(P, z);
		}
		return (uint[])(object)(z);
	}

	public static void Half(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if ((x_[0] & 1) == 0) {
			Nat.ShiftDownBit(8, (uint[])(object)(x_), unchecked((uint)(0)), (uint[])(object)(z_));
		}
		else {
			int c = unchecked((int)(Nat256.Add((uint[])(object)(x_), (uint[])(object)(P), (uint[])(object)(z_))));
			Nat.ShiftDownBit(8, (uint[])(object)(z_), unchecked((uint)(c)));
		}
	}

	public static void Inv(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		Mod.CheckedModOddInverse(P, x_, z_);
	}

	public static int IsZero(uint[] x) {
		int[] x_ = ((int[])(object)x);
		return Nat.EqualToZero(8, x_);
	}

	public static void Multiply(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat256.CreateExt());
		Nat256.Mul((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void MultiplyAddToExt(uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		int c = unchecked((int)(Nat256.MulAddTo((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(zz_))));
		if (c != 0 || ((zz_[15] >>> 1) >= PExt15s1 && Nat.Gte(16, (uint[])(object)(zz_), (uint[])(object)(PExt)))) {
			Nat.SubFrom(16, (uint[])(object)(PExt), (uint[])(object)(zz_));
		}
	}

	public static void Negate(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if (0 != IsZero((uint[])(object)(x_))) {
			Nat256.Sub((uint[])(object)(P), (uint[])(object)(P), (uint[])(object)(z_));
		}
		else {
			Nat256.Sub((uint[])(object)(P), (uint[])(object)(x_), (uint[])(object)(z_));
		}
	}

	public static void Random(SecureRandom r, uint[] z) {
		int[] z_ = ((int[])(object)z);
		byte[] bb = new byte[8 * 4];
		do {
			r.NextBytes(bb);
			Pack.LittleEndianToInt(bb, 0, z_, 0, 8);
		} while (0 == Nat.LessThan(8, (uint[])(object)(z_), (uint[])(object)(P)));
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
		long xx08 = xx_[8] & M;
		long xx09 = xx_[9] & M;
		long xx10 = xx_[10] & M;
		long xx11 = xx_[11] & M;
		long xx12 = xx_[12] & M;
		long xx13 = xx_[13] & M;
		long xx14 = xx_[14] & M;
		long xx15 = xx_[15] & M;
		long t0 = xx08 + xx09;
		long t1 = xx10 + xx11;
		long t2 = xx12 + xx15;
		long t3 = xx13 + xx14;
		long t4 = t3 + (xx15 << 1);
		long ts = t0 + t3;
		long tt = t1 + t2 + ts;
		long cc = 0;
		cc += (xx_[0] & M) + tt + xx13 + xx14 + xx15;
		z_[0] = (int)cc;
		cc >>= 32;
		cc += (xx_[1] & M) + tt - xx08 + xx14 + xx15;
		z_[1] = (int)cc;
		cc >>= 32;
		cc += (xx_[2] & M) - ts;
		z_[2] = (int)cc;
		cc >>= 32;
		cc += (xx_[3] & M) + tt - xx09 - xx10 + xx13;
		z_[3] = (int)cc;
		cc >>= 32;
		cc += (xx_[4] & M) + tt - t1 - xx08 + xx14;
		z_[4] = (int)cc;
		cc >>= 32;
		cc += (xx_[5] & M) + t4 + xx10;
		z_[5] = (int)cc;
		cc >>= 32;
		cc += (xx_[6] & M) + xx11 + xx14 + xx15;
		z_[6] = (int)cc;
		cc >>= 32;
		cc += (xx_[7] & M) + tt + t4 + xx12;
		z_[7] = (int)cc;
		cc >>= 32;
		//        assert cc >= 0;
		Reduce32(unchecked((uint)((int)cc)), (uint[])(object)(z_));
	}

	public static void Reduce32(uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long cc = 0;
		if (x_ != 0) {
			long xx08 = x_ & M;
			cc += (z_[0] & M) + xx08;
			z_[0] = (int)cc;
			cc >>= 32;
			if (cc != 0) {
				cc += (z_[1] & M);
				z_[1] = (int)cc;
				cc >>= 32;
			}
			cc += (z_[2] & M) - xx08;
			z_[2] = (int)cc;
			cc >>= 32;
			cc += (z_[3] & M) + xx08;
			z_[3] = (int)cc;
			cc >>= 32;
			if (cc != 0) {
				cc += (z_[4] & M);
				z_[4] = (int)cc;
				cc >>= 32;
				cc += (z_[5] & M);
				z_[5] = (int)cc;
				cc >>= 32;
				cc += (z_[6] & M);
				z_[6] = (int)cc;
				cc >>= 32;
			}
			cc += (z_[7] & M) + xx08;
			z_[7] = (int)cc;
			cc >>= 32;
			//          assert cc == 0 || cc == 1;
		}
		if (cc != 0 || ((z_[7] >>> 1) >= P7s1 && Nat256.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static void Square(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat256.CreateExt());
		Nat256.Square((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void SquareN(uint[] x, int n, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		//        assert n > 0;
		int[] tt = ((int[])(object)Nat256.CreateExt());
		Nat256.Square((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		while (--n > 0) {
			Nat256.Square((uint[])(object)(z_), (uint[])(object)(tt));
			Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		}
	}

	public static void Subtract(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = Nat256.Sub((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_));
		if (c != 0) {
			SubPInvFrom((uint[])(object)(z_));
		}
	}

	public static void SubtractExt(uint[] xx, uint[] yy, uint[] zz) {
		int[] xx_ = ((int[])(object)xx);
		int[] yy_ = ((int[])(object)yy);
		int[] zz_ = ((int[])(object)zz);
		int c = Nat.Sub(16, (uint[])(object)(xx_), (uint[])(object)(yy_), (uint[])(object)(zz_));
		if (c != 0) {
			Nat.AddTo(16, (uint[])(object)(PExt), (uint[])(object)(zz_));
		}
	}

	public static void Twice(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.ShiftUpBit(8, (uint[])(object)(x_), unchecked((uint)(0)), (uint[])(object)(z_))));
		if (c != 0 || ((z_[7] >>> 1) >= P7s1 && Nat256.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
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
		}
		c += (z_[2] & M) - 1;
		z_[2] = (int)c;
		c >>= 32;
		c += (z_[3] & M) + 1;
		z_[3] = (int)c;
		c >>= 32;
		if (c != 0) {
			c += (z_[4] & M);
			z_[4] = (int)c;
			c >>= 32;
			c += (z_[5] & M);
			z_[5] = (int)c;
			c >>= 32;
			c += (z_[6] & M);
			z_[6] = (int)c;
			c >>= 32;
		}
		c += (z_[7] & M) + 1;
		z_[7] = (int)c;
		//        c >>= 32;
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
		}
		c += (z_[2] & M) + 1;
		z_[2] = (int)c;
		c >>= 32;
		c += (z_[3] & M) - 1;
		z_[3] = (int)c;
		c >>= 32;
		if (c != 0) {
			c += (z_[4] & M);
			z_[4] = (int)c;
			c >>= 32;
			c += (z_[5] & M);
			z_[5] = (int)c;
			c >>= 32;
			c += (z_[6] & M);
			z_[6] = (int)c;
			c >>= 32;
		}
		c += (z_[7] & M) - 1;
		z_[7] = (int)c;
		//        c >>= 32;
	}
}
