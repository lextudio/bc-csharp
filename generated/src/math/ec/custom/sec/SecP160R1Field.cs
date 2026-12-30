namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat160 = Org.BouncyCastle.Math.Raw.Nat160;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SecP160R1Field {
	private const long M = 0xFFFFFFFFL;

	// 2^160 - 2^31 - 1
	internal static readonly int[] P = new int[] { 0x7FFFFFFF, unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF) };

	private static readonly int[] PExt = new int[] { 0x00000001, 0x40000001, 0x00000000, 0x00000000, 0x00000000, unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF) };

	private static readonly int[] PExtInv = new int[] { unchecked((int)0xFFFFFFFF), unchecked((int)0xBFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x00000001, 0x00000001 };

	private const int P4 = unchecked((int)0xFFFFFFFF);

	private const int PExt9 = unchecked((int)0xFFFFFFFF);

	private const int PInv = unchecked((int)0x80000001);

	public static void Add(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat160.Add((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_))));
		if (c != 0 || (z_[4] == P4 && Nat160.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			Nat.AddWordTo(5, unchecked((uint)(PInv)), (uint[])(object)(z_));
		}
	}

	public static void AddExt(uint[] xx, uint[] yy, uint[] zz) {
		int[] xx_ = ((int[])(object)xx);
		int[] yy_ = ((int[])(object)yy);
		int[] zz_ = ((int[])(object)zz);
		int c = unchecked((int)(Nat.Add(10, (uint[])(object)(xx_), (uint[])(object)(yy_), (uint[])(object)(zz_))));
		if (c != 0 || (zz_[9] == PExt9 && Nat.Gte(10, (uint[])(object)(zz_), (uint[])(object)(PExt)))) {
			if (unchecked((int)(Nat.AddTo(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_)))) != 0) {
				Nat.IncAt(10, (uint[])(object)(zz_), PExtInv.Length);
			}
		}
	}

	public static void AddOne(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.Inc(5, (uint[])(object)(x_), (uint[])(object)(z_))));
		if (c != 0 || (z_[4] == P4 && Nat160.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			Nat.AddWordTo(5, unchecked((uint)(PInv)), (uint[])(object)(z_));
		}
	}

	public static uint[] FromBigInteger(BigInteger x) {
		int[] z = Nat160.FromBigInteger(x);
		if (z[4] == P4 && Nat160.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			Nat160.SubFrom((uint[])(object)(P), (uint[])(object)(z));
		}
		return (uint[])(object)(z);
	}

	public static void Half(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if ((x_[0] & 1) == 0) {
			Nat.ShiftDownBit(5, (uint[])(object)(x_), unchecked((uint)(0)), (uint[])(object)(z_));
		}
		else {
			int c = unchecked((int)(Nat160.Add((uint[])(object)(x_), (uint[])(object)(P), (uint[])(object)(z_))));
			Nat.ShiftDownBit(5, (uint[])(object)(z_), unchecked((uint)(c)));
		}
	}

	public static void Inv(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		Mod.CheckedModOddInverse(P, x_, z_);
	}

	public static int IsZero(uint[] x) {
		int[] x_ = ((int[])(object)x);
		return Nat.EqualToZero(5, x_);
	}

	public static void Multiply(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat160.CreateExt());
		Nat160.Mul((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void MultiplyAddToExt(uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		int c = unchecked((int)(Nat160.MulAddTo((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(zz_))));
		if (c != 0 || (zz_[9] == PExt9 && Nat.Gte(10, (uint[])(object)(zz_), (uint[])(object)(PExt)))) {
			if (unchecked((int)(Nat.AddTo(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_)))) != 0) {
				Nat.IncAt(10, (uint[])(object)(zz_), PExtInv.Length);
			}
		}
	}

	public static void Negate(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if (0 != IsZero((uint[])(object)(x_))) {
			Nat160.Sub((uint[])(object)(P), (uint[])(object)(P), (uint[])(object)(z_));
		}
		else {
			Nat160.Sub((uint[])(object)(P), (uint[])(object)(x_), (uint[])(object)(z_));
		}
	}

	public static void Random(SecureRandom r, uint[] z) {
		int[] z_ = ((int[])(object)z);
		byte[] bb = new byte[5 * 4];
		do {
			r.NextBytes(bb);
			Pack.LittleEndianToInt(bb, 0, z_, 0, 5);
		} while (0 == Nat.LessThan(5, (uint[])(object)(z_), (uint[])(object)(P)));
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
		long x5 = xx_[5] & M;
		long x6 = xx_[6] & M;
		long x7 = xx_[7] & M;
		long x8 = xx_[8] & M;
		long x9 = xx_[9] & M;
		long c = 0;
		c += (xx_[0] & M) + x5 + (x5 << 31);
		z_[0] = (int)c;
		c >>>= 32;
		c += (xx_[1] & M) + x6 + (x6 << 31);
		z_[1] = (int)c;
		c >>>= 32;
		c += (xx_[2] & M) + x7 + (x7 << 31);
		z_[2] = (int)c;
		c >>>= 32;
		c += (xx_[3] & M) + x8 + (x8 << 31);
		z_[3] = (int)c;
		c >>>= 32;
		c += (xx_[4] & M) + x9 + (x9 << 31);
		z_[4] = (int)c;
		c >>>= 32;
		//        assert c >>> 32 == 0;
		Reduce32(unchecked((uint)((int)c)), (uint[])(object)(z_));
	}

	public static void Reduce32(uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		if ((x_ != 0 && unchecked((int)(Nat160.MulWordsAdd(unchecked((uint)(PInv)), unchecked((uint)(x_)), (uint[])(object)(z_), 0))) != 0) || (z_[4] == P4 && Nat160.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			Nat.AddWordTo(5, unchecked((uint)(PInv)), (uint[])(object)(z_));
		}
	}

	public static void Square(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat160.CreateExt());
		Nat160.Square((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void SquareN(uint[] x, int n, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		//        assert n > 0;
		int[] tt = ((int[])(object)Nat160.CreateExt());
		Nat160.Square((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		while (--n > 0) {
			Nat160.Square((uint[])(object)(z_), (uint[])(object)(tt));
			Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		}
	}

	public static void Subtract(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = Nat160.Sub((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_));
		if (c != 0) {
			Nat.SubWordFrom(5, unchecked((uint)(PInv)), (uint[])(object)(z_));
		}
	}

	public static void SubtractExt(uint[] xx, uint[] yy, uint[] zz) {
		int[] xx_ = ((int[])(object)xx);
		int[] yy_ = ((int[])(object)yy);
		int[] zz_ = ((int[])(object)zz);
		int c = Nat.Sub(10, (uint[])(object)(xx_), (uint[])(object)(yy_), (uint[])(object)(zz_));
		if (c != 0) {
			if (Nat.SubFrom(PExtInv.Length, (uint[])(object)(PExtInv), (uint[])(object)(zz_)) != 0) {
				Nat.DecAt(10, (uint[])(object)(zz_), PExtInv.Length);
			}
		}
	}

	public static void Twice(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.ShiftUpBit(5, (uint[])(object)(x_), unchecked((uint)(0)), (uint[])(object)(z_))));
		if (c != 0 || (z_[4] == P4 && Nat160.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			Nat.AddWordTo(5, unchecked((uint)(PInv)), (uint[])(object)(z_));
		}
	}
}
