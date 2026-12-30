namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class Utils {
	internal static void FromLongArrayToByteArray(byte[] @out, int outOff, int outLen, long[] @in) {
		int nsLen = outLen >> 3;
		Pack.LongToLittleEndian(@in, 0, nsLen, @out, outOff);
		int partial = outLen & 7;
		if (partial != 0) {
			Pack.LongToLittleEndian_Low(@in[nsLen], @out, outOff + outLen - partial, partial);
		}
	}

	internal static void FromByteArrayToLongArray(long[] @out, byte[] @in, int inOff, int inLen) {
		int nsLen = inLen >> 3;
		Pack.LittleEndianToLong(@in, inOff, @out, 0, nsLen);
		int partial = inLen & 7;
		if (partial != 0) {
			@out[nsLen] = Pack.LittleEndianToLong_Low(@in, inOff + inLen - partial, partial);
		}
	}

	internal static void FromLongArrayToByte32Array(int[] @out, long[] @in) {
		for (int i = 0; i != @in.Length; i++) {
			@out[2 * i] = (int)@in[i];
			@out[2 * i + 1] = (int)(@in[i] >> 32);
		}
	}

	internal static int GetByteSizeFromBitSize(int size) {
		return (size + 7) / 8;
	}

	internal static int GetByte64SizeFromBitSize(int size) {
		return (size + 63) / 64;
	}

	internal static int ToUnsigned8bits(int a) {
		return a & 0xff;
	}

	internal static int ToUnsigned16Bits(int a) {
		return a & 0xffff;
	}
}
