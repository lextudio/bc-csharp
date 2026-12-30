namespace Org.BouncyCastle.Crypto.Fpe;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using RadixConverter = Org.BouncyCastle.Crypto.Utilities.RadixConverter;

public partial class SP80038G {
	internal const string FPE_DISABLED = "org.bouncycastle.fpe.disable";

	internal const string FF1_DISABLED = "org.bouncycastle.fpe.disable_ff1";

	protected const int BLOCK_SIZE = 16;

	protected static readonly double LOG2 = JavaMath.Log(2.0);

	protected static readonly double TWO_TO_96 = JavaMath.Pow(2, 96);

	internal static byte[] DecryptFF1(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak, byte[] buf, int off, int len) {
		CheckArgs(cipher, true, radixConverter.GetRadix(), buf, off, len);
		// Algorithm 8
		int n = len;
		int u = n / 2;
		int v = n - u;
		short[] A = ToShort(buf, off, u);
		short[] B = ToShort(buf, off + u, v);
		short[] rv = DecFF1(cipher, radixConverter, tweak, n, u, v, A, B);
		return ToByte(rv);
	}

	internal static short[] DecryptFF1w(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak, short[] buf, int off, int len) {
		CheckArgs(cipher, true, radixConverter.GetRadix(), buf, off, len);
		// Algorithm 8
		int n = len;
		int u = n / 2;
		int v = n - u;
		short[] A = new short[u];
		short[] B = new short[v];
		JavaSystem.Arraycopy(buf, off, A, 0, u);
		JavaSystem.Arraycopy(buf, off + u, B, 0, v);
		return DecFF1(cipher, radixConverter, tweak, n, u, v, A, B);
	}

	internal static short[] DecFF1(IBlockCipher cipher, RadixConverter radixConverter, byte[] T, int n, int u, int v, short[] A, short[] B) {
		int radix = radixConverter.GetRadix();
		int t = T.Length;
		int b = CalculateB_FF1(radix, v);
		int d = (b + 7) & ~3;
		byte[] P = CalculateP_FF1(radix, (byte)u, n, t);
		BigInteger bigRadix = BigInteger.ValueOf(radix);
		BigInteger[] modUV = CalculateModUV(bigRadix, u, v);
		int m = u;
		for (int i = 9; i >= 0; --i) {
			// i. - iv.
			BigInteger y = CalculateY_FF1(cipher, T, b, d, i, P, A, radixConverter);
			// v.
			m = n - m;
			BigInteger modulus = modUV[i & 1];
			// vi.
			BigInteger c = radixConverter.FromEncoding(B).Subtract(y).Mod(modulus);
			// vii. - ix.
			short[] C = B;
			B = A;
			A = C;
			radixConverter.ToEncoding(c, m, C);
		}
		return ((short[])(object)Arrays.Concatenate((ushort[])(object)(A), (ushort[])(object)(B)));
	}

	internal static byte[] DecryptFF3(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak64, byte[] buf, int off, int len) {
		CheckArgs(cipher, false, radixConverter.GetRadix(), buf, off, len);
		if (tweak64.Length != 8) {
			throw new System.ArgumentException();
		}
		return ImplDecryptFF3(cipher, radixConverter, tweak64, buf, off, len);
	}

	internal static byte[] DecryptFF3_1(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak56, byte[] buf, int off, int len) {
		CheckArgs(cipher, false, radixConverter.GetRadix(), buf, off, len);
		if (tweak56.Length != 7) {
			throw new System.ArgumentException("tweak should be 56 bits");
		}
		byte[] tweak64 = CalculateTweak64_FF3_1(tweak56);
		return ImplDecryptFF3(cipher, radixConverter, tweak64, buf, off, len);
	}

	internal static short[] DecryptFF3_1w(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak56, short[] buf, int off, int len) {
		CheckArgs(cipher, false, radixConverter.GetRadix(), buf, off, len);
		if (tweak56.Length != 7) {
			throw new System.ArgumentException("tweak should be 56 bits");
		}
		byte[] tweak64 = CalculateTweak64_FF3_1(tweak56);
		return ImplDecryptFF3w(cipher, radixConverter, tweak64, buf, off, len);
	}

	internal static byte[] EncryptFF1(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak, byte[] buf, int off, int len) {
		CheckArgs(cipher, true, radixConverter.GetRadix(), buf, off, len);
		// Algorithm 7
		int n = len;
		int u = n / 2;
		int v = n - u;
		short[] A = ToShort(buf, off, u);
		short[] B = ToShort(buf, off + u, v);
		return ToByte(EncFF1(cipher, radixConverter, tweak, n, u, v, A, B));
	}

	internal static short[] EncryptFF1w(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak, short[] buf, int off, int len) {
		CheckArgs(cipher, true, radixConverter.GetRadix(), buf, off, len);
		// Algorithm 7
		int n = len;
		int u = n / 2;
		int v = n - u;
		short[] A = new short[u];
		short[] B = new short[v];
		JavaSystem.Arraycopy(buf, off, A, 0, u);
		JavaSystem.Arraycopy(buf, off + u, B, 0, v);
		return EncFF1(cipher, radixConverter, tweak, n, u, v, A, B);
	}

	private static short[] EncFF1(IBlockCipher cipher, RadixConverter radixConverter, byte[] T, int n, int u, int v, short[] A, short[] B) {
		int radix = radixConverter.GetRadix();
		int t = T.Length;
		int b = CalculateB_FF1(radix, v);
		int d = (b + 7) & ~3;
		byte[] P = CalculateP_FF1(radix, (byte)u, n, t);
		BigInteger bigRadix = BigInteger.ValueOf(radix);
		BigInteger[] modUV = CalculateModUV(bigRadix, u, v);
		int m = v;
		for (int i = 0; i < 10; ++i) {
			// i. - iv.
			BigInteger y = CalculateY_FF1(cipher, T, b, d, i, P, B, radixConverter);
			// v.
			m = n - m;
			BigInteger modulus = modUV[i & 1];
			// vi.
			BigInteger num = radixConverter.FromEncoding(A);
			BigInteger c = num.Add(y).Mod(modulus);
			// vii. - ix.
			short[] C = A;
			A = B;
			B = C;
			radixConverter.ToEncoding(c, m, C);
		}
		return ((short[])(object)Arrays.Concatenate((ushort[])(object)(A), (ushort[])(object)(B)));
	}

	internal static byte[] EncryptFF3(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak64, byte[] buf, int off, int len) {
		CheckArgs(cipher, false, radixConverter.GetRadix(), buf, off, len);
		if (tweak64.Length != 8) {
			throw new System.ArgumentException();
		}
		return ImplEncryptFF3(cipher, radixConverter, tweak64, buf, off, len);
	}

	internal static short[] EncryptFF3w(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak64, short[] buf, int off, int len) {
		CheckArgs(cipher, false, radixConverter.GetRadix(), buf, off, len);
		if (tweak64.Length != 8) {
			throw new System.ArgumentException();
		}
		return ImplEncryptFF3w(cipher, radixConverter, tweak64, buf, off, len);
	}

	internal static short[] EncryptFF3_1w(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak56, short[] buf, int off, int len) {
		CheckArgs(cipher, false, radixConverter.GetRadix(), buf, off, len);
		if (tweak56.Length != 7) {
			throw new System.ArgumentException("tweak should be 56 bits");
		}
		byte[] tweak64 = CalculateTweak64_FF3_1(tweak56);
		return EncryptFF3w(cipher, radixConverter, tweak64, buf, off, len);
	}

	internal static byte[] EncryptFF3_1(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak56, byte[] buf, int off, int len) {
		CheckArgs(cipher, false, radixConverter.GetRadix(), buf, off, len);
		if (tweak56.Length != 7) {
			throw new System.ArgumentException("tweak should be 56 bits");
		}
		byte[] tweak64 = CalculateTweak64_FF3_1(tweak56);
		return EncryptFF3(cipher, radixConverter, tweak64, buf, off, len);
	}

	protected static int CalculateB_FF1(int radix, int v) {
		//        return (BigInteger.valueOf(radix).pow(v).subtract(BigInteger.ONE).bitLength() + 7) / 8;
		int powersOfTwo = Integers.NumberOfTrailingZeros(radix);
		int bits = powersOfTwo * v;
		int oddPart = radix >>> powersOfTwo;
		if (oddPart != 1) {
			// Old version with rounding issues, especially for power of 2 radix, but maybe others.
			//            bits += (int)Math.ceil(Math.log((double)oddPart) * (double)v / LOG2);
			// Exact calculation, with possible performance issues if v is too large.
			bits += BigInteger.ValueOf(oddPart).Pow(v).BitLength();
		}
		return (bits + 7) / 8;
	}

	protected static BigInteger[] CalculateModUV(BigInteger bigRadix, int u, int v) {
		BigInteger[] modUV = new BigInteger[2];
		modUV[0] = bigRadix.Pow(u);
		modUV[1] = modUV[0];
		if (v != u) {
			modUV[1] = modUV[1].Multiply(bigRadix);
		}
		return modUV;
	}

	protected static byte[] CalculateP_FF1(int radix, byte uLow, int n, int t) {
		byte[] P = new byte[BLOCK_SIZE];
		P[0] = 1;
		P[1] = 2;
		P[2] = 1;
		// Radix
		P[3] = 0;
		P[4] = (byte)(radix >> 8);
		P[5] = (byte)radix;
		P[6] = 10;
		P[7] = uLow;
		Pack.IntToBigEndian(n, P, 8);
		Pack.IntToBigEndian(t, P, 12);
		return P;
	}

	protected static byte[] CalculateTweak64_FF3_1(byte[] tweak56) {
		byte[] tweak64 = new byte[8];
		tweak64[0] = tweak56[0];
		tweak64[1] = tweak56[1];
		tweak64[2] = tweak56[2];
		tweak64[3] = (byte)(tweak56[3] & 0xF0);
		tweak64[4] = tweak56[4];
		tweak64[5] = tweak56[5];
		tweak64[6] = tweak56[6];
		tweak64[7] = (byte)((sbyte)tweak56[3] << 4);
		return tweak64;
	}

	protected static BigInteger CalculateY_FF1(IBlockCipher cipher, byte[] T, int b, int d, int round, byte[] P, short[] AB, RadixConverter radixConverter) {
		int t = T.Length;
		// i.
		BigInteger numAB = radixConverter.FromEncoding(AB);
		byte[] bytesAB = BigIntegers.AsUnsignedByteArray(numAB);
		int zeroes = -(t + b + 1) & 15;
		byte[] Q = new byte[t + zeroes + 1 + b];
		JavaSystem.Arraycopy(T, 0, Q, 0, t);
		Q[t + zeroes] = (byte)round;
		JavaSystem.Arraycopy(bytesAB, 0, Q, Q.Length - bytesAB.Length, bytesAB.Length);
		// ii.
		byte[] R = Prf(cipher, Arrays.Concatenate(P, Q));
		// iii.
		byte[] sBlocks = R;
		if (d > BLOCK_SIZE) {
			int sBlocksLen = (d + BLOCK_SIZE - 1) / BLOCK_SIZE;
			sBlocks = new byte[sBlocksLen * BLOCK_SIZE];
			int j0 = Pack.BigEndianToInt(R, BLOCK_SIZE - 4);
			JavaSystem.Arraycopy(R, 0, sBlocks, 0, BLOCK_SIZE);
			for (int j = 1; j < sBlocksLen; ++j) {
				int sOff = j * BLOCK_SIZE;
				JavaSystem.Arraycopy(R, 0, sBlocks, sOff, BLOCK_SIZE - 4);
				Pack.IntToBigEndian(j0 ^ j, sBlocks, sOff + BLOCK_SIZE - 4);
				cipher.ProcessBlock(sBlocks, sOff, sBlocks, sOff);
			}
		}
		// iv.
		return Num(sBlocks, 0, d);
	}

	protected static BigInteger CalculateY_FF3(IBlockCipher cipher, byte[] T, int wOff, int round, short[] AB, RadixConverter radixConverter) {
		// ii.
		byte[] P = new byte[BLOCK_SIZE];
		Pack.IntToBigEndian(Pack.BigEndianToInt(T, wOff) ^ round, P, 0);
		BigInteger numAB = radixConverter.FromEncoding(AB);
		BigIntegers.AsUnsignedByteArray(numAB, P, 4, BLOCK_SIZE - 4);
		// iii.
		Arrays.ReverseInPlace(P);
		cipher.ProcessBlock(P, 0, P, 0);
		Arrays.ReverseInPlace(P);
		byte[] S = P;
		// iv.
		return Num(S, 0, S.Length);
	}

	protected static void CheckArgs(IBlockCipher cipher, bool isFF1, int radix, short[] buf, int off, int len) {
		CheckCipher(cipher);
		if (radix < 2 || radix > (1 << 16)) {
			throw new System.ArgumentException();
		}
		CheckData(isFF1, radix, buf, off, len);
	}

	protected static void CheckArgs(IBlockCipher cipher, bool isFF1, int radix, byte[] buf, int off, int len) {
		CheckCipher(cipher);
		if (radix < 2 || radix > (1 << 8)) {
			throw new System.ArgumentException();
		}
		CheckData(isFF1, radix, buf, off, len);
	}

	protected static void CheckCipher(IBlockCipher cipher) {
		if (BLOCK_SIZE != cipher.GetBlockSize()) {
			throw new System.ArgumentException();
		}
	}

	protected static void CheckData(bool isFF1, int radix, short[] buf, int off, int len) {
		CheckLength(isFF1, radix, len);
		for (int i = 0; i < len; ++i) {
			int b = buf[off + i] & 0xFFFF;
			if (b >= radix) {
				throw new System.ArgumentException("input data outside of radix");
			}
		}
	}

	protected static void CheckData(bool isFF1, int radix, byte[] buf, int off, int len) {
		CheckLength(isFF1, radix, len);
		for (int i = 0; i < len; ++i) {
			int b = buf[off + i] & 0xFF;
			if (b >= radix) {
				throw new System.ArgumentException("input data outside of radix");
			}
		}
	}

	private static void CheckLength(bool isFF1, int radix, int len) {
		if (len < 2 || JavaMath.Pow(radix, len) < 1000000) {
			throw new System.ArgumentException("input too short");
		}
		if (!isFF1) {
			int maxLen = 2 * (int)JavaMath.Floor(JavaMath.Log(TWO_TO_96) / JavaMath.Log(radix));
			if (len > maxLen) {
				throw new System.ArgumentException("maximum input length is " + maxLen);
			}
		}
	}

	protected static byte[] ImplDecryptFF3(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak64, byte[] buf, int off, int len) {
		// Algorithm 10
		byte[] T = tweak64;
		int n = len;
		int v = n / 2;
		int u = n - v;
		short[] A = ToShort(buf, off, u);
		short[] B = ToShort(buf, off + u, v);
		short[] rv = DecFF3_1(cipher, radixConverter, T, n, v, u, A, B);
		return ToByte(rv);
	}

	protected static short[] ImplDecryptFF3w(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak64, short[] buf, int off, int len) {
		// Algorithm 10
		byte[] T = tweak64;
		int n = len;
		int v = n / 2;
		int u = n - v;
		short[] A = new short[u];
		short[] B = new short[v];
		JavaSystem.Arraycopy(buf, off, A, 0, u);
		JavaSystem.Arraycopy(buf, off + u, B, 0, v);
		return DecFF3_1(cipher, radixConverter, T, n, v, u, A, B);
	}

	private static short[] DecFF3_1(IBlockCipher cipher, RadixConverter radixConverter, byte[] T, int n, int v, int u, short[] A, short[] B) {
		BigInteger bigRadix = BigInteger.ValueOf(radixConverter.GetRadix());
		BigInteger[] modVU = CalculateModUV(bigRadix, v, u);
		int m = u;
		// Note we keep A, B in reverse order throughout
		Arrays.ReverseInPlace(A);
		Arrays.ReverseInPlace(B);
		for (int i = 7; i >= 0; --i) {
			// i.
			m = n - m;
			BigInteger modulus = modVU[1 - (i & 1)];
			int wOff = 4 - ((i & 1) * 4);
			// ii. - iv.
			BigInteger y = CalculateY_FF3(cipher, T, wOff, i, A, radixConverter);
			// v.
			BigInteger c = radixConverter.FromEncoding(B).Subtract(y).Mod(modulus);
			// vi. - viii.
			short[] C = B;
			B = A;
			A = C;
			radixConverter.ToEncoding(c, m, C);
		}
		Arrays.ReverseInPlace(A);
		Arrays.ReverseInPlace(B);
		return ((short[])(object)Arrays.Concatenate((ushort[])(object)(A), (ushort[])(object)(B)));
	}

	protected static byte[] ImplEncryptFF3(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak64, byte[] buf, int off, int len) {
		// Algorithm 9
		byte[] T = tweak64;
		int n = len;
		int v = n / 2;
		int u = n - v;
		short[] A = ToShort(buf, off, u);
		short[] B = ToShort(buf, off + u, v);
		short[] rv = EncFF3_1(cipher, radixConverter, T, n, v, u, A, B);
		return ToByte(rv);
	}

	protected static short[] ImplEncryptFF3w(IBlockCipher cipher, RadixConverter radixConverter, byte[] tweak64, short[] buf, int off, int len) {
		// Algorithm 9
		byte[] T = tweak64;
		int n = len;
		int v = n / 2;
		int u = n - v;
		short[] A = new short[u];
		short[] B = new short[v];
		JavaSystem.Arraycopy(buf, off, A, 0, u);
		JavaSystem.Arraycopy(buf, off + u, B, 0, v);
		return EncFF3_1(cipher, radixConverter, T, n, v, u, A, B);
	}

	private static short[] EncFF3_1(IBlockCipher cipher, RadixConverter radixConverter, byte[] t, int n, int v, int u, short[] a, short[] b) {
		BigInteger bigRadix = BigInteger.ValueOf(radixConverter.GetRadix());
		BigInteger[] modVU = CalculateModUV(bigRadix, v, u);
		int m = v;
		// Note we keep A, B in reverse order throughout
		Arrays.ReverseInPlace(a);
		Arrays.ReverseInPlace(b);
		for (int i = 0; i < 8; ++i) {
			// i.
			m = n - m;
			BigInteger modulus = modVU[1 - (i & 1)];
			int wOff = 4 - ((i & 1) * 4);
			// ii. - iv.
			BigInteger y = CalculateY_FF3(cipher, t, wOff, i, b, radixConverter);
			// v.
			BigInteger c = radixConverter.FromEncoding(a).Add(y).Mod(modulus);
			// vi. - viii.
			short[] C = a;
			a = b;
			b = C;
			radixConverter.ToEncoding(c, m, C);
		}
		Arrays.ReverseInPlace(a);
		Arrays.ReverseInPlace(b);
		return ((short[])(object)Arrays.Concatenate((ushort[])(object)(a), (ushort[])(object)(b)));
	}

	protected static BigInteger Num(byte[] buf, int off, int len) {
		return new BigInteger(1, Arrays.CopyOfRange(buf, off, off + len));
	}

	protected static byte[] Prf(IBlockCipher c, byte[] x) {
		if ((x.Length % BLOCK_SIZE) != 0) {
			throw new System.ArgumentException();
		}
		int m = x.Length / BLOCK_SIZE;
		byte[] y = new byte[BLOCK_SIZE];
		for (int i = 0; i < m; ++i) {
			Bytes.XorTo(BLOCK_SIZE, x, i * BLOCK_SIZE, y, 0);
			c.ProcessBlock(y, 0, y, 0);
		}
		return y;
	}

	private static byte[] ToByte(short[] buf) {
		byte[] s = new byte[buf.Length];
		for (int i = 0; i != s.Length; i++) {
			s[i] = (byte)buf[i];
		}
		return s;
	}

	private static short[] ToShort(byte[] buf, int off, int len) {
		short[] s = new short[len];
		for (int i = 0; i != s.Length; i++) {
			s[i] = (short)(buf[off + i] & 0xFF);
		}
		return s;
	}
}
