namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat512 = Org.BouncyCastle.Math.Raw.Nat512;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SecP521R1Field {
	// 2^521 - 1
	internal static readonly int[] P = new int[] { unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x1FF };

	private const int P16 = 0x1FF;

	public static void Add(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.Add(16, (uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_)))) + x_[16] + y_[16];
		if (c > P16 || (c == P16 && Nat.Eq(16, (uint[])(object)(z_), (uint[])(object)(P)))) {
			c += unchecked((int)(Nat.Inc(16, (uint[])(object)(z_))));
			c &= P16;
		}
		z_[16] = c;
	}

	public static void AddOne(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int c = unchecked((int)(Nat.Inc(16, (uint[])(object)(x_), (uint[])(object)(z_)))) + x_[16];
		if (c > P16 || (c == P16 && Nat.Eq(16, (uint[])(object)(z_), (uint[])(object)(P)))) {
			c += unchecked((int)(Nat.Inc(16, (uint[])(object)(z_))));
			c &= P16;
		}
		z_[16] = c;
	}

	public static uint[] FromBigInteger(BigInteger x) {
		int[] z = ((int[])(object)Nat.FromBigInteger(521, x));
		if (Nat.Eq(17, (uint[])(object)(z), (uint[])(object)(P))) {
			Nat.Zero(17, (uint[])(object)(z));
		}
		return (uint[])(object)(z);
	}

	public static void Half(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int x16 = x_[16];
		int c = unchecked((int)(Nat.ShiftDownBit(16, (uint[])(object)(x_), unchecked((uint)(x16)), (uint[])(object)(z_))));
		z_[16] = (x16 >>> 1) | (c >>> 23);
	}

	public static void Inv(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		Mod.CheckedModOddInverse(P, x_, z_);
	}

	public static int IsZero(uint[] x) {
		int[] x_ = ((int[])(object)x);
		return Nat.EqualToZero(17, x_);
	}

	public static void Multiply(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat.Create(33));
		ImplMultiply((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void Multiply(uint[] x, uint[] y, uint[] z, uint[] tt) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int[] tt_ = ((int[])(object)tt);
		ImplMultiply((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(tt_));
		Reduce((uint[])(object)(tt_), (uint[])(object)(z_));
	}

	public static void Negate(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		if (0 != IsZero((uint[])(object)(x_))) {
			Nat.Sub(17, (uint[])(object)(P), (uint[])(object)(P), (uint[])(object)(z_));
		}
		else {
			Nat.Sub(17, (uint[])(object)(P), (uint[])(object)(x_), (uint[])(object)(z_));
		}
	}

	public static void Random(SecureRandom r, uint[] z) {
		int[] z_ = ((int[])(object)z);
		byte[] bb = new byte[17 * 4];
		do {
			r.NextBytes(bb);
			Pack.LittleEndianToInt(bb, 0, z_, 0, 17);
			z_[16] &= P16;
		} while (0 == Nat.LessThan(17, (uint[])(object)(z_), (uint[])(object)(P)));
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
		//        assert xx[32] >>> 18 == 0;
		int xx32 = xx_[32];
		int c = unchecked((int)(Nat.ShiftDownBits(16, (uint[])(object)(xx_), 16, 9, unchecked((uint)(xx32)), (uint[])(object)(z_), 0))) >>> 23;
		c += xx32 >>> 9;
		c += unchecked((int)(Nat.AddTo(16, (uint[])(object)(xx_), (uint[])(object)(z_))));
		if (c > P16 || (c == P16 && Nat.Eq(16, (uint[])(object)(z_), (uint[])(object)(P)))) {
			c += unchecked((int)(Nat.Inc(16, (uint[])(object)(z_))));
			c &= P16;
		}
		z_[16] = c;
	}

	public static void Reduce23(uint[] z) {
		int[] z_ = ((int[])(object)z);
		int z16 = z_[16];
		int c = unchecked((int)(Nat.AddWordTo(16, unchecked((uint)(z16 >>> 9)), (uint[])(object)(z_)))) + (z16 & P16);
		if (c > P16 || (c == P16 && Nat.Eq(16, (uint[])(object)(z_), (uint[])(object)(P)))) {
			c += unchecked((int)(Nat.Inc(16, (uint[])(object)(z_))));
			c &= P16;
		}
		z_[16] = c;
	}

	public static void Square(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] tt = ((int[])(object)Nat.Create(33));
		ImplSquare((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
	}

	public static void Square(uint[] x, uint[] z, uint[] tt) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] tt_ = ((int[])(object)tt);
		ImplSquare((uint[])(object)(x_), (uint[])(object)(tt_));
		Reduce((uint[])(object)(tt_), (uint[])(object)(z_));
	}

	public static void SquareN(uint[] x, int n, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		//        assert n > 0;
		int[] tt = ((int[])(object)Nat.Create(33));
		ImplSquare((uint[])(object)(x_), (uint[])(object)(tt));
		Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		while (--n > 0) {
			ImplSquare((uint[])(object)(z_), (uint[])(object)(tt));
			Reduce((uint[])(object)(tt), (uint[])(object)(z_));
		}
	}

	public static void SquareN(uint[] x, int n, uint[] z, uint[] tt) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int[] tt_ = ((int[])(object)tt);
		//        assert n > 0;
		ImplSquare((uint[])(object)(x_), (uint[])(object)(tt_));
		Reduce((uint[])(object)(tt_), (uint[])(object)(z_));
		while (--n > 0) {
			ImplSquare((uint[])(object)(z_), (uint[])(object)(tt_));
			Reduce((uint[])(object)(tt_), (uint[])(object)(z_));
		}
	}

	public static void Subtract(uint[] x, uint[] y, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] z_ = ((int[])(object)z);
		int c = Nat.Sub(16, (uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(z_)) + x_[16] - y_[16];
		if (c < 0) {
			c += Nat.Dec(16, (uint[])(object)(z_));
			c &= P16;
		}
		z_[16] = c;
	}

	public static void Twice(uint[] x, uint[] z) {
		int[] x_ = ((int[])(object)x);
		int[] z_ = ((int[])(object)z);
		int x16 = x_[16];
		int c = unchecked((int)(Nat.ShiftUpBit(16, (uint[])(object)(x_), unchecked((uint)(x16 << 23)), (uint[])(object)(z_)))) | (x16 << 1);
		z_[16] = c & P16;
	}

	protected static void ImplMultiply(uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		Nat512.Mul((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(zz_));
		int x16 = x_[16];
		int y16 = y_[16];
		zz_[32] = unchecked((int)(Nat.Mul31BothAdd(16, unchecked((uint)(x16)), (uint[])(object)(y_), unchecked((uint)(y16)), (uint[])(object)(x_), (uint[])(object)(zz_), 16))) + (x16 * y16);
	}

	protected static void ImplSquare(uint[] x, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] zz_ = ((int[])(object)zz);
		Nat512.Square((uint[])(object)(x_), (uint[])(object)(zz_));
		int x16 = x_[16];
		zz_[32] = unchecked((int)(Nat.MulWordAddTo(16, unchecked((uint)(x16 << 1)), (uint[])(object)(x_), 0, (uint[])(object)(zz_), 16))) + (x16 * x16);
	}
}
