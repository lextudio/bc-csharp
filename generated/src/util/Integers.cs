namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/// <summary>Utility methods and constants for ints.</summary>
public partial class Integers {
	public const int Bytes = 4;

	public const int Size = Integer.SIZE;

	public static int BitCount(int i) {
		return Integer.BitCount(i);
	}

	public static int BitLength(int i) {
		return Size - NumberOfLeadingZeros(i);
	}

	public static int Compare(int x, int y) {
		// @since 1.7
		//        return Integer.compare(x, y);
		return x < y ? -1 : x == y ? 0 : 1;
	}

	public static int CompareUnsigned(int x, int y) {
		// @since 1.8
		//        return Integer.compareUnsigned(x, y);
		return Compare(x + Integer.MIN_VALUE, y + Integer.MIN_VALUE);
	}

	public static int HighestOneBit(int i) {
		return Integer.HighestOneBit(i);
	}

	public static int LowestOneBit(int i) {
		return Integer.LowestOneBit(i);
	}

	public static int NumberOfLeadingZeros(int i) {
		return Integer.NumberOfLeadingZeros(i);
	}

	public static int NumberOfTrailingZeros(int i) {
		return Integer.NumberOfTrailingZeros(i);
	}

	public static int Reverse(int i) {
		return Integer.Reverse(i);
	}

	public static int ReverseBytes(int i) {
		return Integer.ReverseBytes(i);
	}

	public static int RotateLeft(int i, int distance) {
		return Integer.RotateLeft(i, distance);
	}

	public static int RotateRight(int i, int distance) {
		return Integer.RotateRight(i, distance);
	}

	/// <summary>
	/// Return the big-endian encoding of <c>i</c> taken as an unsigned 32-bit value, in the fewest
	/// octets that hold its significant bits: 0 is the empty array, 255 is <c>FF</c>, 256 is
	/// <c>01 00</c>, and a negative argument takes all four.
	/// </summary>
	public static byte[] ToUnsignedByteArray(int i) {
		int len = (BitLength(i) + 7) >>> 3;
		byte[] bs = new byte[len];
		for (int pos = len - 1; pos >= 0; --pos) {
			bs[pos] = (byte)i;
			i >>>= 8;
		}
		return bs;
	}

	public static int? ValueOf(int value) {
		return Integer.ValueOf(value);
	}
}
