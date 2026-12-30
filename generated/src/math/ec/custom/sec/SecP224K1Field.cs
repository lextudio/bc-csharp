namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat224 = Org.BouncyCastle.Math.Raw.Nat224;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SecP224K1Field {
	// 2^224 - 2^32 - 2^12 - 2^11 - 2^9 - 2^7 - 2^4 - 2 - 1
	internal static readonly int[] P = new int[] { unchecked((int)0xFFFFE56D), unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF) };

	private static readonly int[] PExt = new int[] { 0x02C23069, 0x00003526, 0x00000001, 0x00000000, 0x00000000, 0x00000000, 0x00000000, unchecked((int)0xFFFFCADA), unchecked((int)0xFFFFFFFD), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF) };

	private static readonly int[] PExtInv = new int[] { unchecked((int)0xFD3DCF97), unchecked((int)0xFFFFCAD9), unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x00003525, 0x00000002 };

	private const int P6 = unchecked((int)0xFFFFFFFF);

	private const int PExt13 = unchecked((int)0xFFFFFFFF);

	private const int PInv33 = 0x1A93;

	public static void Add(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat224.Add((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_))));
		if (c != 0 || (z_[6] == P6 && Nat224.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			Nat.Add33To(7, unchecked((uint)(PInv33)), (uint[])(object)(z_));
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
			Nat.Add33To(7, unchecked((uint)(PInv33)), (uint[])(object)(z_));
		}
	}

	public static uint[] FromBigInteger(BigInteger x) {
		int[] z = Nat224.FromBigInteger(x);
		if (z[6] == P6 && Nat224.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			Nat.Add33To(7, unchecked((uint)(PInv33)), (uint[])(object)(z));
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
		long cc = unchecked((long)(Nat224.Mul33Add(unchecked((uint)(PInv33)), (uint[])(object)(xx_), 7, (uint[])(object)(xx_), 0, (uint[])(object)(z_), 0)));
		int c = unchecked((int)(Nat224.Mul33DWordAdd(unchecked((uint)(PInv33)), unchecked((ulong)(cc)), (uint[])(object)(z_), 0)));
		// assert c == 0L || c == 1L;
		if (c != 0 || (z_[6] == P6 && Nat224.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			Nat.Add33To(7, unchecked((uint)(PInv33)), (uint[])(object)(z_));
		}
	}

	public static void Reduce32(uint x, uint[] z) {
		int x_ = unchecked((int)(x));
		int[] z_ = ((int[])(object)z);
		if ((x_ != 0 && unchecked((int)(Nat224.Mul33WordAdd(unchecked((uint)(PInv33)), unchecked((uint)(x_)), (uint[])(object)(z_), 0))) != 0) || (z_[6] == P6 && Nat224.Gte((uint[])(object)(z_), (uint[])(object)(P)))) {
			Nat.Add33To(7, unchecked((uint)(PInv33)), (uint[])(object)(z_));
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
			Nat.Sub33From(7, unchecked((uint)(PInv33)), (uint[])(object)(z_));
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
			Nat.Add33To(7, unchecked((uint)(PInv33)), (uint[])(object)(z_));
		}
	}
}
