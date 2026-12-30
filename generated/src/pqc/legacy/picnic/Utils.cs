namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;
using Integers = Org.BouncyCastle.Utilities.Integers;

internal partial class Utils {
	protected internal static int NumBytes(int numBits) {
		return (numBits == 0) ? 0 : ((numBits - 1) / 8 + 1);
	}

	protected internal static int Ceil_log2(int x) {
		if (x == 0) {
			return 0;
		}
		return 32 - Nlz(x - 1);
	}

	private static int Nlz(int x) {
		int n;
		if (x == 0) {
			return (32);
		}
		n = 1;
		if ((x >>> 16) == 0) {
			n = n + 16;
			x = x << 16;
		}
		if ((x >>> 24) == 0) {
			n = n + 8;
			x = x << 8;
		}
		if ((x >>> 28) == 0) {
			n = n + 4;
			x = x << 4;
		}
		if ((x >>> 30) == 0) {
			n = n + 2;
			x = x << 2;
		}
		n = n - (x >>> 31);
		return n;
	}

	protected static int Parity(byte[] data, int len) {
		byte x = data[0];
		for (int i = 1; i < len; i++) {
			x ^= data[i];
		}
		return Integers.BitCount(x & 0xFF) & 1;
	}

	protected internal static int Parity16(int x) {
		return Integers.BitCount(x & 0xFFFF) & 1;
	}

	protected internal static int Parity32(int x) {
		return Integers.BitCount(x) & 1;
	}

	/* Set a specific bit in a byte array to a given value */
	protected internal static void SetBitInWordArray(int[] array, int bitNumber, int val) {
		SetBit(array, bitNumber, val);
	}

	/* Get one bit from a 32-bit int array */
	protected internal static int GetBitFromWordArray(int[] array, int bitNumber) {
		return GetBit(array, bitNumber);
	}

	/* Get one bit from a byte array */
	protected internal static byte GetBit(byte[] array, int bitNumber) {
		int arrayPos = bitNumber >>> 3;
		int bitPos = (bitNumber & 7) ^ 7;
		return (byte)(((sbyte)array[arrayPos] >>> bitPos) & 1);
	}

	/* Get a crumb (i.e. two bits) from a byte array. */
	protected internal static byte GetCrumbAligned(byte[] array, int crumbNumber) {
		int arrayPos = crumbNumber >>> 2;
		int bitPos = ((crumbNumber << 1) & 6) ^ 6;
		int b = (int)(sbyte)array[arrayPos] >>> bitPos;
		return (byte)((b & 1) << 1 | (b & 2) >> 1);
	}

	protected internal static int GetBit(int word, int bitNumber) {
		int bitPos = bitNumber ^ 7;
		return (word >>> bitPos) & 1;
	}

	/* Get one bit from a byte array */
	protected static int GetBit(int[] array, int bitNumber) {
		int arrayPos = bitNumber >>> 5;
		int bitPos = (bitNumber & 31) ^ 7;
		return (array[arrayPos] >>> bitPos) & 1;
	}

	protected internal static void SetBit(byte[] array, int bitNumber, byte val) {
		int arrayPos = bitNumber >>> 3;
		int bitPos = (bitNumber & 7) ^ 7;
		int t = (sbyte)array[arrayPos];
		t &= ~(1 << bitPos);
		t |= (int)(sbyte)val << bitPos;
		array[arrayPos] = (byte)t;
	}

	protected internal static int SetBit(int word, int bitNumber, int bit) {
		int bitPos = bitNumber ^ 7;
		word &= ~(1 << bitPos);
		word |= bit << bitPos;
		return word;
	}

	/* Set a specific bit in a int array to a given value */
	protected internal static void SetBit(int[] array, int bitNumber, int val) {
		int arrayPos = bitNumber >>> 5;
		int bitPos = (bitNumber & 31) ^ 7;
		int t = array[arrayPos];
		t &= ~(1 << bitPos);
		t |= val << bitPos;
		array[arrayPos] = t;
	}

	protected internal static void ZeroTrailingBits(int[] data, int bitLength) {
		int partialWord = bitLength & 31;
		if (partialWord != 0) {
			data[bitLength >>> 5] &= GetTrailingBitsMask(bitLength);
		}
	}

	protected internal static int GetTrailingBitsMask(int bitLength) {
		int partialShift = bitLength & ~7;
		int mask = ~(unchecked((int)0xFFFFFFFF) << partialShift);
		int partialByte = bitLength & 7;
		if (partialByte != 0) {
			mask ^= ((0xFF00 >>> partialByte) & 0xFF) << partialShift;
		}
		return mask;
	}
}
