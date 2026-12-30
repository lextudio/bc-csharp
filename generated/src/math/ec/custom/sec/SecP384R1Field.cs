namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat384 = Org.BouncyCastle.Math.Raw.Nat384;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SecP384R1Field {
	private const long M = 0xFFFFFFFFL;

	// 2^384 - 2^128 - 2^96 + 2^32 - 1
	internal static readonly int[] P = new int[] { unchecked((int)0xFFFFFFFF), 0x00000000, 0x00000000, unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF) };

	private static readonly int[] PExt = new int[] { 0x00000001, unchecked((int)0xFFFFFFFE), 0x00000000, 0x00000002, 0x00000000, unchecked((int)0xFFFFFFFE), 0x00000000, 0x00000002, 0x00000001, 0x00000000, 0x00000000, 0x00000000, unchecked((int)0xFFFFFFFE), 0x00000001, 0x00000000, unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFD), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF) };

	private static readonly int[] PExtInv = new int[] { unchecked((int)0xFFFFFFFF), 0x00000001, unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFD), unchecked((int)0xFFFFFFFF), 0x00000001, unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFD), unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x00000001, unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), 0x00000001, 0x00000002 };

	private const int P11 = unchecked((int)0xFFFFFFFF);

	private const int PExt23 = unchecked((int)0xFFFFFFFF);

	public static void Add(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.Add(12, (uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_))));
		if (c != 0 || (z_[11] == P11 && Nat.Gte(12, (uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static void AddExt(uint[] xx, uint[] yy, uint[] zz) {
		int[] xx_ = ((int[])(object)xx);
		int[] yy_ = ((int[])(object)yy);
		int[] zz_ = ((int[])(object)zz);
		int c = unchecked((int)(Nat.Add(24, (uint[])(object)(xx_), (uint[])(object)(yy_), (uint[])(object)(zz_))));
		if (c != 0 || (zz_[23] == PExt23 && Nat.Gte(24, (uint[])(object)(zz_), (uint[])(object)(PExt)))) {
			if (unchecked((int)(Nat.AddTo(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_)))) != 0) {
				Nat.IncAt(24, (uint[])(object)(zz_), PExtInv.Length);
			}
		}
	}

	public static void AddOne(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.Inc(12, (uint[])(object)(x_), (uint[])(object)(z_))));
		if (c != 0 || (z_[11] == P11 && Nat.Gte(12, (uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static uint[] FromBigInteger(BigInteger x) {
		int[] z = ((int[])(object)Nat.FromBigInteger(384, x));
		if (z[11] == P11 && Nat.Gte(12, (uint[])(object)(z), (uint[])(object)(P))) {
			Nat.SubFrom(12, (uint[])(object)(P), (uint[])(object)(z));
		}
		return (uint[])(object)(z);
	}

	public static void Half(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if ((x_[0] & 1) == 0) {
			Nat.ShiftDownBit(12, (uint[])(object)(x_), unchecked((uint)(0)), (uint[])(object)(z_));
		}
		else {
			int c = unchecked((int)(Nat.Add(12, (uint[])(object)(x_), (uint[])(object)(P), (uint[])(object)(z_))));
			Nat.ShiftDownBit(12, (uint[])(object)(z_), unchecked((uint)(c)));
		}
	}

	public static void Inv(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		Mod.CheckedModOddInverse(P, x_, z_);
	}

	public static int IsZero(uint[] x) {
		int[] x_ = ((int[])(object)x);
		return Nat.EqualToZero(12, x_);
	}

	public static void Multiply(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat.Create(24));
		Nat384.Mul((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void Multiply(uint[] x, uint[] y, uint[] z, uint[] tt) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int[] tt_ = ((int[])(object)tt);
		Nat384.Mul((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(tt_));
		Reduce((uint[])(object)(tt_), (uint[])(object)(z_));
	}

	public static void Negate(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if (0 != IsZero((uint[])(object)(x_))) {
			Nat.Sub(12, (uint[])(object)(P), (uint[])(object)(P), (uint[])(object)(z_));
		}
		else {
			Nat.Sub(12, (uint[])(object)(P), (uint[])(object)(x_), (uint[])(object)(z_));
		}
	}

	public static void Random(SecureRandom r, uint[] z) {
		int[] z_ = ((int[])(object)z);
		byte[] bb = new byte[12 * 4];
		do {
			r.NextBytes(bb);
			Pack.LittleEndianToInt(bb, 0, z_, 0, 12);
		} while (0 == Nat.LessThan(12, (uint[])(object)(z_), (uint[])(object)(P)));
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
		long xx16 = xx_[16] & M;
		long xx17 = xx_[17] & M;
		long xx18 = xx_[18] & M;
		long xx19 = xx_[19] & M;
		long xx20 = xx_[20] & M;
		long xx21 = xx_[21] & M;
		long xx22 = xx_[22] & M;
		long xx23 = xx_[23] & M;
		long n = 1;
		long t0 = (xx_[12] & M) + xx20 - n;
		long t1 = (xx_[13] & M) + xx22;
		long t2 = (xx_[14] & M) + xx22 + xx23;
		long t3 = (xx_[15] & M) + xx23;
		long t4 = xx17 + xx21;
		long t5 = xx21 - xx23;
		long t6 = xx22 - xx23;
		long t7 = t0 + t5;
		long cc = 0;
		cc += (xx_[0] & M) + t7;
		z_[0] = (int)cc;
		cc >>= 32;
		cc += (xx_[1] & M) + xx23 - t0 + t1;
		z_[1] = (int)cc;
		cc >>= 32;
		cc += (xx_[2] & M) - xx21 - t1 + t2;
		z_[2] = (int)cc;
		cc >>= 32;
		cc += (xx_[3] & M) - t2 + t3 + t7;
		z_[3] = (int)cc;
		cc >>= 32;
		cc += (xx_[4] & M) + xx16 + xx21 + t1 - t3 + t7;
		z_[4] = (int)cc;
		cc >>= 32;
		cc += (xx_[5] & M) - xx16 + t1 + t2 + t4;
		z_[5] = (int)cc;
		cc >>= 32;
		cc += (xx_[6] & M) + xx18 - xx17 + t2 + t3;
		z_[6] = (int)cc;
		cc >>= 32;
		cc += (xx_[7] & M) + xx16 + xx19 - xx18 + t3;
		z_[7] = (int)cc;
		cc >>= 32;
		cc += (xx_[8] & M) + xx16 + xx17 + xx20 - xx19;
		z_[8] = (int)cc;
		cc >>= 32;
		cc += (xx_[9] & M) + xx18 - xx20 + t4;
		z_[9] = (int)cc;
		cc >>= 32;
		cc += (xx_[10] & M) + xx18 + xx19 - t5 + t6;
		z_[10] = (int)cc;
		cc >>= 32;
		cc += (xx_[11] & M) + xx19 + xx20 - t6;
		z_[11] = (int)cc;
		cc >>= 32;
		cc += n;
		//        assert cc >= 0;
		Reduce32(unchecked((uint)((int)cc)), (uint[])(object)(z_));
	}

	public static void Reduce32(uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long cc = 0;
		if (x_ != 0) {
			long xx12 = x_ & M;
			cc += (z_[0] & M) + xx12;
			z_[0] = (int)cc;
			cc >>= 32;
			cc += (z_[1] & M) - xx12;
			z_[1] = (int)cc;
			cc >>= 32;
			if (cc != 0) {
				cc += (z_[2] & M);
				z_[2] = (int)cc;
				cc >>= 32;
			}
			cc += (z_[3] & M) + xx12;
			z_[3] = (int)cc;
			cc >>= 32;
			cc += (z_[4] & M) + xx12;
			z_[4] = (int)cc;
			cc >>= 32;
			//            assert cc == 0 || cc == 1;
		}
		if ((cc != 0 && unchecked((int)(Nat.IncAt(12, (uint[])(object)(z_), 5))) != 0) || (z_[11] == P11 && Nat.Gte(12, (uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static void Square(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat.Create(24));
		Nat384.Square((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void Square(uint[] x, uint[] z, uint[] tt) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] tt_ = ((int[])(object)tt);
		Nat384.Square((uint[])(object)(x_), (uint[])(object)(tt_));
		Reduce((uint[])(object)(tt_), (uint[])(object)(z_));
	}

	public static void SquareN(uint[] x, int n, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		//        assert n > 0;
		int[] tt = ((int[])(object)Nat.Create(24));
		Nat384.Square((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		while (--n > 0) {
			Nat384.Square((uint[])(object)(z_), (uint[])(object)(tt));
			Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		}
	}

	public static void SquareN(uint[] x, int n, uint[] z, uint[] tt) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] tt_ = ((int[])(object)tt);
		//        assert n > 0;
		Nat384.Square((uint[])(object)(x_), (uint[])(object)(tt_));
		Reduce((uint[])(object)(tt_), (uint[])(object)(z_));
		while (--n > 0) {
			Nat384.Square((uint[])(object)(z_), (uint[])(object)(tt_));
			Reduce((uint[])(object)(tt_), (uint[])(object)(z_));
		}
	}

	public static void Subtract(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = Nat.Sub(12, (uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_));
		if (c != 0) {
			SubPInvFrom((uint[])(object)(z_));
		}
	}

	public static void SubtractExt(uint[] xx, uint[] yy, uint[] zz) {
		int[] xx_ = ((int[])(object)xx);
		int[] yy_ = ((int[])(object)yy);
		int[] zz_ = ((int[])(object)zz);
		int c = Nat.Sub(24, (uint[])(object)(xx_), (uint[])(object)(yy_), (uint[])(object)(zz_));
		if (c != 0) {
			if (Nat.SubFrom(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_)) != 0) {
				Nat.DecAt(24, (uint[])(object)(zz_), PExtInv.Length);
			}
		}
	}

	public static void Twice(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.ShiftUpBit(12, (uint[])(object)(x_), unchecked((uint)(0)), (uint[])(object)(z_))));
		if (c != 0 || (z_[11] == P11 && Nat.Gte(12, (uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	private static void AddPInvTo(uint[] z) {
		int[] z_ = ((int[])(object)z);
		long c = (z_[0] & M) + 1;
		z_[0] = (int)c;
		c >>= 32;
		c += (z_[1] & M) - 1;
		z_[1] = (int)c;
		c >>= 32;
		if (c != 0) {
			c += (z_[2] & M);
			z_[2] = (int)c;
			c >>= 32;
		}
		c += (z_[3] & M) + 1;
		z_[3] = (int)c;
		c >>= 32;
		c += (z_[4] & M) + 1;
		z_[4] = (int)c;
		c >>= 32;
		if (c != 0) {
			Nat.IncAt(12, (uint[])(object)(z_), 5);
		}
	}

	private static void SubPInvFrom(uint[] z) {
		int[] z_ = ((int[])(object)z);
		long c = (z_[0] & M) - 1;
		z_[0] = (int)c;
		c >>= 32;
		c += (z_[1] & M) + 1;
		z_[1] = (int)c;
		c >>= 32;
		if (c != 0) {
			c += (z_[2] & M);
			z_[2] = (int)c;
			c >>= 32;
		}
		c += (z_[3] & M) - 1;
		z_[3] = (int)c;
		c >>= 32;
		c += (z_[4] & M) - 1;
		z_[4] = (int)c;
		c >>= 32;
		if (c != 0) {
			Nat.DecAt(12, (uint[])(object)(z_), 5);
		}
	}
}
