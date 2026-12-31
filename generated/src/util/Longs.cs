namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;
using Nat = Org.BouncyCastle.Math.Raw.Nat;

/// <summary>Utility methods and constants for longs.</summary>
public partial class Longs {
	public const int Bytes = 8;

	public const int Size = Long.SIZE;

	public static int BitCount(long i) {
		return Long.BitCount(i);
	}

	public static int BitLength(long i) {
		return Size - NumberOfLeadingZeros(i);
	}

	public static int Compare(long x, long y) {
		return Long.Compare(x, y);
	}

	public static int CompareUnsigned(long x, long y) {
		return Long.CompareUnsigned(x, y);
	}

	public static long DivideUnsigned(long x, long y) {
		return Long.DivideUnsigned(x, y);
	}

	public static long HighestOneBit(long i) {
		return Long.HighestOneBit(i);
	}

	public static long LowestOneBit(long i) {
		return Long.LowestOneBit(i);
	}

	public static int NumberOfLeadingZeros(long i) {
		return Long.NumberOfLeadingZeros(i);
	}

	public static int NumberOfTrailingZeros(long i) {
		return Long.NumberOfTrailingZeros(i);
	}

	public static long ParseUnsignedLong(string s) {
		return Long.ParseUnsignedLong(s);
	}

	public static long Reverse(long i) {
		return Long.Reverse(i);
	}

	public static long ReverseBytes(long i) {
		return Long.ReverseBytes(i);
	}

	public static long RotateLeft(long i, int distance) {
		return Long.RotateLeft(i, distance);
	}

	public static long RotateRight(long i, int distance) {
		return Long.RotateRight(i, distance);
	}

	/// <summary>
	/// Return the big-endian encoding of <c>i</c> taken as an unsigned 64-bit value, in the fewest
	/// octets that hold its significant bits: 0 is the empty array, 255 is <c>FF</c>, 256 is
	/// <c>01 00</c>, and a negative argument takes all eight.
	/// </summary>
	public static byte[] ToUnsignedByteArray(long i) {
		int len = (BitLength(i) + 7) >>> 3;
		byte[] bs = new byte[len];
		for (int pos = len - 1; pos >= 0; --pos) {
			bs[pos] = (byte)i;
			i >>>= 8;
		}
		return bs;
	}

	public static long? ValueOf(long value) {
		return Long.ValueOf(value);
	}

	/// <remarks>Deprecated. Use <see cref="Nat.XorTo64"/> instead.</remarks>
	public static void XorTo(int len, long[] x, int xOff, long[] z, int zOff) {
		Nat.XorTo64(len, (ulong[])(object)(x), xOff, (ulong[])(object)(z), zOff);
	}
}
