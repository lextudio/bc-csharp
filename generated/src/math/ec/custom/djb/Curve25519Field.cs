namespace Org.BouncyCastle.Math.EC.Custom.Djb;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Mod = Org.BouncyCastle.Math.Raw.Mod;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class Curve25519Field {
	private const long M = 0xFFFFFFFFL;

	// 2^255 - 19
	internal static readonly int[] P = new int[] { unchecked((int)0xFFFFFFED), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x7FFFFFFF };

	private const int P7 = 0x7FFFFFFF;

	private static readonly int[] PExt = new int[] { 0x00000169, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, unchecked((int)0xFFFFFFED), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x3FFFFFFF };

	private const int PInv = 0x13;

	public static void Add(int[] x, int[] y, int[] z) {
		Nat256.Add((uint[])(object)(x), (uint[])(object)(y), (uint[])(object)(z));
		if (Nat256.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			SubPFrom(z);
		}
	}

	public static void AddExt(int[] xx, int[] yy, int[] zz) {
		Nat.Add(16, (uint[])(object)(xx), (uint[])(object)(yy), (uint[])(object)(zz));
		if (Nat.Gte(16, (uint[])(object)(zz), (uint[])(object)(PExt))) {
			SubPExtFrom(zz);
		}
	}

	public static void AddOne(int[] x, int[] z) {
		Nat.Inc(8, (uint[])(object)(x), (uint[])(object)(z));
		if (Nat256.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			SubPFrom(z);
		}
	}

	public static int[] FromBigInteger(BigInteger x) {
		int[] z = Nat256.FromBigInteger(x);
		while (Nat256.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			Nat256.SubFrom(P, z);
		}
		return z;
	}

	public static void Half(int[] x, int[] z) {
		if ((x[0] & 1) == 0) {
			Nat.ShiftDownBit(8, (uint[])(object)(x), unchecked((uint)(0)), (uint[])(object)(z));
		}
		else {
			Nat256.Add((uint[])(object)(x), (uint[])(object)(P), (uint[])(object)(z));
			Nat.ShiftDownBit(8, (uint[])(object)(z), unchecked((uint)(0)));
		}
	}

	public static void Inv(int[] x, int[] z) {
		Mod.CheckedModOddInverse(P, x, z);
	}

	public static int IsZero(int[] x) {
		return Nat.EqualToZero(8, x);
	}

	public static void Multiply(int[] x, int[] y, int[] z) {
		int[] tt = ((int[])(object)Nat256.CreateExt());
		Nat256.Mul((uint[])(object)(x), (uint[])(object)(y), (uint[])(object)(tt));
		Reduce(tt, z);
	}

	public static void MultiplyAddToExt(int[] x, int[] y, int[] zz) {
		Nat256.MulAddTo((uint[])(object)(x), (uint[])(object)(y), (uint[])(object)(zz));
		if (Nat.Gte(16, (uint[])(object)(zz), (uint[])(object)(PExt))) {
			SubPExtFrom(zz);
		}
	}

	public static void Negate(int[] x, int[] z) {
		if (0 != IsZero(x)) {
			Nat256.Sub((uint[])(object)(P), (uint[])(object)(P), (uint[])(object)(z));
		}
		else {
			Nat256.Sub((uint[])(object)(P), (uint[])(object)(x), (uint[])(object)(z));
		}
	}

	public static void Random(SecureRandom r, int[] z) {
		byte[] bb = new byte[8 * 4];
		do {
			r.NextBytes(bb);
			Pack.LittleEndianToInt(bb, 0, z, 0, 8);
			z[7] &= P7;
		} while (0 == Nat.LessThan(8, (uint[])(object)(z), (uint[])(object)(P)));
	}

	public static void RandomMult(SecureRandom r, int[] z) {
		do {
			Random(r, z);
		} while (0 != IsZero(z));
	}

	public static void Reduce(int[] xx, int[] z) {
		//        assert xx[15] >>> 30 == 0;
		int xx07 = xx[7];
		Nat.ShiftUpBit(8, (uint[])(object)(xx), 8, unchecked((uint)(xx07)), (uint[])(object)(z), 0);
		int c = unchecked((int)(Nat256.MulByWordAddTo(unchecked((uint)(PInv)), (uint[])(object)(xx), (uint[])(object)(z)))) << 1;
		int z7 = z[7];
		c += (z7 >>> 31) - (xx07 >>> 31);
		z7 &= P7;
		z7 += unchecked((int)(Nat.AddWordTo(7, unchecked((uint)(c * PInv)), (uint[])(object)(z))));
		z[7] = z7;
		if (Nat256.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			SubPFrom(z);
		}
	}

	public static void Reduce27(int x, int[] z) {
		//        assert x >>> 26 == 0;
		int z7 = z[7];
		int c = (x << 1 | z7 >>> 31);
		z7 &= P7;
		z7 += unchecked((int)(Nat.AddWordTo(7, unchecked((uint)(c * PInv)), (uint[])(object)(z))));
		z[7] = z7;
		if (Nat256.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			SubPFrom(z);
		}
	}

	public static void Square(int[] x, int[] z) {
		int[] tt = ((int[])(object)Nat256.CreateExt());
		Nat256.Square((uint[])(object)(x), (uint[])(object)(tt));
		Reduce(tt, z);
	}

	public static void SquareN(int[] x, int n, int[] z) {
		//        assert n > 0;
		int[] tt = ((int[])(object)Nat256.CreateExt());
		Nat256.Square((uint[])(object)(x), (uint[])(object)(tt));
		Reduce(tt, z);
		while (--n > 0) {
			Nat256.Square((uint[])(object)(z), (uint[])(object)(tt));
			Reduce(tt, z);
		}
	}

	public static void Subtract(int[] x, int[] y, int[] z) {
		int c = Nat256.Sub((uint[])(object)(x), (uint[])(object)(y), (uint[])(object)(z));
		if (c != 0) {
			AddPTo(z);
		}
	}

	public static void SubtractExt(int[] xx, int[] yy, int[] zz) {
		int c = Nat.Sub(16, (uint[])(object)(xx), (uint[])(object)(yy), (uint[])(object)(zz));
		if (c != 0) {
			AddPExtTo(zz);
		}
	}

	public static void Twice(int[] x, int[] z) {
		Nat.ShiftUpBit(8, (uint[])(object)(x), unchecked((uint)(0)), (uint[])(object)(z));
		if (Nat256.Gte((uint[])(object)(z), (uint[])(object)(P))) {
			SubPFrom(z);
		}
	}

	private static int AddPTo(int[] z) {
		long c = (z[0] & M) - PInv;
		z[0] = (int)c;
		c >>= 32;
		if (c != 0) {
			c = Nat.DecAt(7, (uint[])(object)(z), 1);
		}
		c += (z[7] & M) + ((unchecked(P7 + 1)) & M);
		z[7] = (int)c;
		c >>= 32;
		return (int)c;
	}

	private static int AddPExtTo(int[] zz) {
		long c = (zz[0] & M) + (PExt[0] & M);
		zz[0] = (int)c;
		c >>= 32;
		if (c != 0) {
			c = unchecked((int)(Nat.IncAt(8, (uint[])(object)(zz), 1)));
		}
		c += (zz[8] & M) - PInv;
		zz[8] = (int)c;
		c >>= 32;
		if (c != 0) {
			c = Nat.DecAt(15, (uint[])(object)(zz), 9);
		}
		c += (zz[15] & M) + ((PExt[15] + 1) & M);
		zz[15] = (int)c;
		c >>= 32;
		return (int)c;
	}

	private static int SubPFrom(int[] z) {
		long c = (z[0] & M) + PInv;
		z[0] = (int)c;
		c >>= 32;
		if (c != 0) {
			c = unchecked((int)(Nat.IncAt(7, (uint[])(object)(z), 1)));
		}
		c += (z[7] & M) - ((unchecked(P7 + 1)) & M);
		z[7] = (int)c;
		c >>= 32;
		return (int)c;
	}

	private static int SubPExtFrom(int[] zz) {
		long c = (zz[0] & M) - (PExt[0] & M);
		zz[0] = (int)c;
		c >>= 32;
		if (c != 0) {
			c = Nat.DecAt(8, (uint[])(object)(zz), 1);
		}
		c += (zz[8] & M) + PInv;
		zz[8] = (int)c;
		c >>= 32;
		if (c != 0) {
			c = unchecked((int)(Nat.IncAt(15, (uint[])(object)(zz), 9)));
		}
		c += (zz[15] & M) - ((PExt[15] + 1) & M);
		zz[15] = (int)c;
		c >>= 32;
		return (int)c;
	}
}
