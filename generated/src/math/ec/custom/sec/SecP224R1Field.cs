namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat224 = Org.BouncyCastle.Math.Raw.Nat224;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SecP224R1Field {
	private const long M = 0xFFFFFFFFL;

	// 2^224 - 2^96 + 1
	internal static readonly int[] P = new int[] { 0x00000001, 0x00000000, 0x00000000, unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF) };

	private static readonly int[] PExt = new int[] { 0x00000001, 0x00000000, 0x00000000, unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x00000000, 0x00000002, 0x00000000, 0x00000000, unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF) };

	private static readonly int[] PExtInv = new int[] { unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x00000001, 0x00000000, 0x00000000, unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFD), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x00000001 };

	private const int P6 = unchecked((int)0xFFFFFFFF);

	private const int PExt13 = unchecked((int)0xFFFFFFFF);

	public static void Add(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat224.Add((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_))));
		if (c != 0 || (z_[6] == P6 && Nat224.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static void AddExt(uint[] xx, uint[] yy, uint[] zz) {
		int[] xx_ = ((int[])(object)xx);
		int[] yy_ = ((int[])(object)yy);
		int[] zz_ = ((int[])(object)zz);
		int c = unchecked((int)(Nat.Add(14, (uint[])(object)(xx_), (uint[])(object)(yy_), (uint[])(object)(zz_))));
		if (c != 0 || (zz_[13] == PExt13 && Nat.Gte(14, (uint[])(object)(zz_), (uint[])(object)(PExt)))) {
			if (unchecked((int)(Nat.AddTo(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_)))) != 0) {
				Nat.IncAt(14, (uint[])(object)(zz_), PExtInv.Length);
			}
		}
	}

	public static void AddOne(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.Inc(7, (uint[])(object)(x_), (uint[])(object)(z_))));
		if (c != 0 || (z_[6] == P6 && Nat224.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static uint[] FromBigInteger(BigInteger x) {
		int[] z = Nat224.FromBigInteger(x);
		if (z[6] == P6 && Nat224.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			Nat224.SubFrom((uint[])(object)(P), (uint[])(object)(z));
		}
		return (uint[])(object)(z);
	}

	public static void Half(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if ((x_[0] & 1) == 0) {
			Nat.ShiftDownBit(7, (uint[])(object)(x_), unchecked((uint)(0)), (uint[])(object)(z_));
		}
		else {
			int c = unchecked((int)(Nat224.Add((uint[])(object)(x_), (uint[])(object)(P), (uint[])(object)(z_))));
			Nat.ShiftDownBit(7, (uint[])(object)(z_), unchecked((uint)(c)));
		}
	}

	public static void Inv(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		Mod.CheckedModOddInverse(P, x_, z_);
	}

	public static int IsZero(uint[] x) {
		int[] x_ = ((int[])(object)x);
		return Nat.EqualToZero(7, x_);
	}

	public static void Multiply(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat224.CreateExt());
		Nat224.Mul((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void MultiplyAddToExt(uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		int c = unchecked((int)(Nat224.MulAddTo((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(zz_))));
		if (c != 0 || (zz_[13] == PExt13 && Nat.Gte(14, (uint[])(object)(zz_), (uint[])(object)(PExt)))) {
			if (unchecked((int)(Nat.AddTo(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_)))) != 0) {
				Nat.IncAt(14, (uint[])(object)(zz_), PExtInv.Length);
			}
		}
	}

	public static void Negate(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if (0 != IsZero((uint[])(object)(x_))) {
			Nat224.Sub((uint[])(object)(P), (uint[])(object)(P), (uint[])(object)(z_));
		}
		else {
			Nat224.Sub((uint[])(object)(P), (uint[])(object)(x_), (uint[])(object)(z_));
		}
	}

	public static void Random(SecureRandom r, uint[] z) {
		int[] z_ = ((int[])(object)z);
		byte[] bb = new byte[7 * 4];
		do {
			r.NextBytes(bb);
			Pack.LittleEndianToInt(bb, 0, z_, 0, 7);
		} while (0 == Nat.LessThan(7, (uint[])(object)(z_), (uint[])(object)(P)));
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
		long xx10 = xx_[10] & M;
		long xx11 = xx_[11] & M;
		long xx12 = xx_[12] & M;
		long xx13 = xx_[13] & M;
		long n = 1;
		long t0 = (xx_[7] & M) + xx11 - n;
		long t1 = (xx_[8] & M) + xx12;
		long t2 = (xx_[9] & M) + xx13;
		long cc = 0;
		cc += (xx_[0] & M) - t0;
		long z0 = cc & M;
		cc >>= 32;
		cc += (xx_[1] & M) - t1;
		z_[1] = (int)cc;
		cc >>= 32;
		cc += (xx_[2] & M) - t2;
		z_[2] = (int)cc;
		cc >>= 32;
		cc += (xx_[3] & M) + t0 - xx10;
		long z3 = cc & M;
		cc >>= 32;
		cc += (xx_[4] & M) + t1 - xx11;
		z_[4] = (int)cc;
		cc >>= 32;
		cc += (xx_[5] & M) + t2 - xx12;
		z_[5] = (int)cc;
		cc >>= 32;
		cc += (xx_[6] & M) + xx10 - xx13;
		z_[6] = (int)cc;
		cc >>= 32;
		cc += n;
		//        assert cc >= 0;
		z3 += cc;
		z0 -= cc;
		z_[0] = (int)z0;
		cc = z0 >> 32;
		if (cc != 0) {
			cc += (z_[1] & M);
			z_[1] = (int)cc;
			cc >>= 32;
			cc += (z_[2] & M);
			z_[2] = (int)cc;
			z3 += cc >> 32;
		}
		z_[3] = (int)z3;
		cc = z3 >> 32;
		//        assert cc == 0 || cc == 1;
		if ((cc != 0 && unchecked((int)(Nat.IncAt(7, (uint[])(object)(z_), 4))) != 0) || (z_[6] == P6 && Nat224.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static void Reduce32(uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		long cc = 0;
		if (x_ != 0) {
			long xx07 = x_ & M;
			cc += (z_[0] & M) - xx07;
			z_[0] = (int)cc;
			cc >>= 32;
			if (cc != 0) {
				cc += (z_[1] & M);
				z_[1] = (int)cc;
				cc >>= 32;
				cc += (z_[2] & M);
				z_[2] = (int)cc;
				cc >>= 32;
			}
			cc += (z_[3] & M) + xx07;
			z_[3] = (int)cc;
			cc >>= 32;
			//            assert cc == 0 || cc == 1;
		}
		if ((cc != 0 && unchecked((int)(Nat.IncAt(7, (uint[])(object)(z_), 4))) != 0) || (z_[6] == P6 && Nat224.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	public static void Square(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat224.CreateExt());
		Nat224.Square((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void SquareN(uint[] x, int n, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		//        assert n > 0;
		int[] tt = ((int[])(object)Nat224.CreateExt());
		Nat224.Square((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		while (--n > 0) {
			Nat224.Square((uint[])(object)(z_), (uint[])(object)(tt));
			Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		}
	}

	public static void Subtract(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = Nat224.Sub((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_));
		if (c != 0) {
			SubPInvFrom((uint[])(object)(z_));
		}
	}

	public static void SubtractExt(uint[] xx, uint[] yy, uint[] zz) {
		int[] xx_ = ((int[])(object)xx);
		int[] yy_ = ((int[])(object)yy);
		int[] zz_ = ((int[])(object)zz);
		int c = Nat.Sub(14, (uint[])(object)(xx_), (uint[])(object)(yy_), (uint[])(object)(zz_));
		if (c != 0) {
			if (Nat.SubFrom(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_)) != 0) {
				Nat.DecAt(14, (uint[])(object)(zz_), PExtInv.Length);
			}
		}
	}

	public static void Twice(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.ShiftUpBit(7, (uint[])(object)(x_), unchecked((uint)(0)), (uint[])(object)(z_))));
		if (c != 0 || (z_[6] == P6 && Nat224.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			AddPInvTo((uint[])(object)(z_));
		}
	}

	private static void AddPInvTo(uint[] z) {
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
		c += (z_[3] & M) + 1;
		z_[3] = (int)c;
		c >>= 32;
		if (c != 0) {
			Nat.IncAt(7, (uint[])(object)(z_), 4);
		}
	}

	private static void SubPInvFrom(uint[] z) {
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
		c += (z_[3] & M) - 1;
		z_[3] = (int)c;
		c >>= 32;
		if (c != 0) {
			Nat.DecAt(7, (uint[])(object)(z_), 4);
		}
	}
}
