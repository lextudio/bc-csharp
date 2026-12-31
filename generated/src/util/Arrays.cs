namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>General array utilities.</summary>
public sealed partial class Arrays {
	private Arrays() {
		// static class, hide constructor
	}

	/// <summary>Sort an array using the given comparator, delegating to <c>java.util.Arrays.sort</c>.</summary>
	/// <param name="a">the array to sort, in place.</param>
	/// <param name="c">the comparator determining the order.</param>
	/// <remarks>
	/// Wrapped here for the same reason as the other BC platform wrappers: it gives the legacy
	/// distributions one place to substitute an implementation if their runtime lacks it. The sort
	/// is stable, so elements that compare equal keep their relative order.
	/// </remarks>
	public static void Sort(object[] a, Comparator<object> c) {
		global::Org.BouncyCastle.Sharpen.Arrays.Sort<object>(a, c);
	}

	public static bool AreAllZeroes(byte[] buf, int off, int len) {
		int bits = 0;
		for (int i = 0; i < len; ++i) {
			bits |= (sbyte)buf[off + i];
		}
		return bits == 0;
	}

	public static bool AreEqual(bool[] a, bool[] b) {
		return global::Org.BouncyCastle.Sharpen.Arrays.Equals(a, b);
	}

	public static bool AreEqual(byte[] a, byte[] b) {
		return global::Org.BouncyCastle.Sharpen.Arrays.Equals(a, b);
	}

	public static bool AreEqual(byte[] a, int aFromIndex, int aToIndex, byte[] b, int bFromIndex, int bToIndex) {
		int aLength = aToIndex - aFromIndex;
		int bLength = bToIndex - bFromIndex;
		if (aLength != bLength) {
			return false;
		}
		for (int i = 0; i < aLength; ++i) {
			if (a[aFromIndex + i] != b[bFromIndex + i]) {
				return false;
			}
		}
		return true;
	}

	public static bool AreEqual(char[] a, char[] b) {
		return global::Org.BouncyCastle.Sharpen.Arrays.Equals(a, b);
	}

	public static bool AreEqual(int[] a, int[] b) {
		return global::Org.BouncyCastle.Sharpen.Arrays.Equals(a, b);
	}

	public static bool AreEqual(long[] a, long[] b) {
		return global::Org.BouncyCastle.Sharpen.Arrays.Equals(a, b);
	}

	public static bool AreEqual(object[] a, object[] b) {
		return global::Org.BouncyCastle.Sharpen.Arrays.Equals(a, b);
	}

	public static bool AreEqual(short[] a, short[] b) {
		return global::Org.BouncyCastle.Sharpen.Arrays.Equals(a, b);
	}

	/// <summary>
	/// A constant time equals comparison - does not terminate early if
	/// test will fail. For best results always pass the expected value
	/// as the first parameter.
	/// </summary>
	/// <param name="expected">first array</param>
	/// <param name="supplied">second array</param>
	/// <returns>true if arrays equal, false otherwise.</returns>
	public static bool ConstantTimeAreEqual(byte[] expected, byte[] supplied) {
		if (expected == null || supplied == null) {
			return false;
		}
		if (expected == supplied) {
			return true;
		}
		int len = (expected.Length < supplied.Length) ? expected.Length : supplied.Length;
		int nonEqual = expected.Length ^ supplied.Length;
		for (int i = 0; i != len; i++) {
			nonEqual |= ((sbyte)expected[i] ^ (sbyte)supplied[i]);
		}
		for (int i = len; i < supplied.Length; i++) {
			nonEqual |= ((sbyte)supplied[i] ^ ~(sbyte)supplied[i]);
		}
		return nonEqual == 0;
	}

	public static bool ConstantTimeAreEqual(int len, byte[] a, int aOff, byte[] b, int bOff) {
		if (null == a) {
			throw new System.ArgumentNullException(null, "'a' cannot be null");
		}
		if (null == b) {
			throw new System.ArgumentNullException(null, "'b' cannot be null");
		}
		if (len < 0) {
			throw new System.ArgumentException("'len' cannot be negative");
		}
		if (aOff > (a.Length - len)) {
			throw new System.IndexOutOfRangeException("'aOff' value invalid for specified length");
		}
		if (bOff > (b.Length - len)) {
			throw new System.IndexOutOfRangeException("'bOff' value invalid for specified length");
		}
		int d = 0;
		for (int i = 0; i < len; ++i) {
			d |= ((sbyte)a[aOff + i] ^ (sbyte)b[bOff + i]);
		}
		return 0 == d;
	}

	public static bool ConstantTimeAreEqual(int len, long[] a, int aOff, long[] b, int bOff) {
		if (null == a) {
			throw new System.ArgumentNullException(null, "'a' cannot be null");
		}
		if (null == b) {
			throw new System.ArgumentNullException(null, "'b' cannot be null");
		}
		if (len < 0) {
			throw new System.ArgumentException("'len' cannot be negative");
		}
		if (aOff > (a.Length - len)) {
			throw new System.IndexOutOfRangeException("'aOff' value invalid for specified length");
		}
		if (bOff > (b.Length - len)) {
			throw new System.IndexOutOfRangeException("'bOff' value invalid for specified length");
		}
		long d = 0;
		for (int i = 0; i < len; ++i) {
			d |= (a[aOff + i] ^ b[bOff + i]);
		}
		return 0L == d;
	}

	/// <summary>
	/// A constant time equals comparison - does not terminate early if
	/// comparison fails. For best results always pass the expected value
	/// as the first parameter.
	/// </summary>
	/// <param name="expected">first array</param>
	/// <param name="supplied">second array</param>
	/// <returns>true if arrays equal, false otherwise.</returns>
	public static bool ConstantTimeAreEqual(char[] expected, char[] supplied) {
		if (expected == null || supplied == null) {
			return false;
		}
		if (expected == supplied) {
			return true;
		}
		int len = JavaMath.Min(expected.Length, supplied.Length);
		int nonEqual = expected.Length ^ supplied.Length;
		// do the char-wise comparison
		for (int i = 0; i != len; i++) {
			nonEqual |= (expected[i] ^ supplied[i]);
		}
		// If supplied is longer than expected, iterate over rest of supplied with NOPs
		for (int i = len; i < supplied.Length; i++) {
			nonEqual |= ((sbyte)((byte)supplied[i]) ^ (sbyte)((byte)(~supplied[i])));
		}
		return nonEqual == 0;
	}

	public static bool ConstantTimeAreEqual(long[] expected, long[] supplied) {
		if (expected == null || supplied == null) {
			return false;
		}
		if (expected == supplied) {
			return true;
		}
		int len = (expected.Length < supplied.Length) ? expected.Length : supplied.Length;
		long nonEqual = expected.Length ^ supplied.Length;
		for (int i = 0; i != len; i++) {
			nonEqual |= (expected[i] ^ supplied[i]);
		}
		for (int i = len; i < supplied.Length; i++) {
			nonEqual |= (supplied[i] ^ ~supplied[i]);
		}
		return nonEqual == 0;
	}

	public static int CompareUnsigned(byte[] a, byte[] b) {
		if (a == b) {
			return 0;
		}
		if (a == null) {
			return -1;
		}
		if (b == null) {
			return 1;
		}
		int minLen = JavaMath.Min(a.Length, b.Length);
		for (int i = 0; i < minLen; ++i) {
			int aVal = a[i] & 0xFF;
			int bVal = b[i] & 0xFF;
			if (aVal < bVal) {
				return -1;
			}
			if (aVal > bVal) {
				return 1;
			}
		}
		if (a.Length < b.Length) {
			return -1;
		}
		if (a.Length > b.Length) {
			return 1;
		}
		return 0;
	}

	public static bool Contains(bool[] a, bool val) {
		for (int i = 0; i < a.Length; ++i) {
			if (a[i] == val) {
				return true;
			}
		}
		return false;
	}

	public static bool Contains(byte[] a, byte val) {
		for (int i = 0; i < a.Length; ++i) {
			if (a[i] == val) {
				return true;
			}
		}
		return false;
	}

	public static bool Contains(char[] a, char val) {
		for (int i = 0; i < a.Length; ++i) {
			if (a[i] == val) {
				return true;
			}
		}
		return false;
	}

	public static bool Contains(int[] a, int val) {
		for (int i = 0; i < a.Length; ++i) {
			if (a[i] == val) {
				return true;
			}
		}
		return false;
	}

	public static bool Contains(long[] a, long val) {
		for (int i = 0; i < a.Length; ++i) {
			if (a[i] == val) {
				return true;
			}
		}
		return false;
	}

	public static bool Contains(short[] a, short val) {
		for (int i = 0; i < a.Length; ++i) {
			if (a[i] == val) {
				return true;
			}
		}
		return false;
	}

	public static void Fill(bool[] a, bool val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, val);
	}

	public static void Fill(bool[] a, int fromIndex, int toIndex, bool val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, fromIndex, toIndex, val);
	}

	public static void Fill(byte[] a, byte val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, val);
	}

	public static void Fill(byte[] a, int fromIndex, int toIndex, byte val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, fromIndex, toIndex, val);
	}

	public static void Fill(char[] a, char val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, val);
	}

	public static void Fill(char[] a, int fromIndex, int toIndex, char val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, fromIndex, toIndex, val);
	}

	public static void Fill(int[] a, int val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, val);
	}

	public static void Fill(int[] a, int fromIndex, int toIndex, int val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, fromIndex, toIndex, val);
	}

	public static void Fill(ulong[] a, ulong val) {
		long[] a_ = ((long[])(object)a);
		long val_ = unchecked((long)(val));
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a_, val_);
	}

	public static void Fill(long[] a, int fromIndex, int toIndex, long val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, fromIndex, toIndex, val);
	}

	public static void Fill(object[] a, object val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, val);
	}

	public static void Fill(object[] a, int fromIndex, int toIndex, object val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, fromIndex, toIndex, val);
	}

	public static void Fill(short[] a, short val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, val);
	}

	public static void Fill(short[] a, int fromIndex, int toIndex, short val) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(a, fromIndex, toIndex, val);
	}

	public static int HashCode(byte[] data) {
		if (data == null) {
			return 0;
		}
		int i = data.Length;
		int hc = i + 1;
		while (--i >= 0) {
			hc *= 257;
			hc ^= (sbyte)data[i];
		}
		return hc;
	}

	public static int HashCode(byte[] data, int off, int len) {
		if (data == null) {
			return 0;
		}
		int i = len;
		int hc = i + 1;
		while (--i >= 0) {
			hc *= 257;
			hc ^= (sbyte)data[off + i];
		}
		return hc;
	}

	public static int HashCode(char[] data) {
		if (data == null) {
			return 0;
		}
		int i = data.Length;
		int hc = i + 1;
		while (--i >= 0) {
			hc *= 257;
			hc ^= data[i];
		}
		return hc;
	}

	public static int HashCode(int[][] ints) {
		int hc = 0;
		for (int i = 0; i != ints.Length; i++) {
			hc = hc * 257 + HashCode(ints[i]);
		}
		return hc;
	}

	public static int HashCode(int[] data) {
		if (data == null) {
			return 0;
		}
		int i = data.Length;
		int hc = i + 1;
		while (--i >= 0) {
			hc *= 257;
			hc ^= data[i];
		}
		return hc;
	}

	public static int HashCode(int[] data, int off, int len) {
		if (data == null) {
			return 0;
		}
		int i = len;
		int hc = i + 1;
		while (--i >= 0) {
			hc *= 257;
			hc ^= data[off + i];
		}
		return hc;
	}

	public static int HashCode(long[] data) {
		if (data == null) {
			return 0;
		}
		int i = data.Length;
		int hc = i + 1;
		while (--i >= 0) {
			long di = data[i];
			hc *= 257;
			hc ^= (int)di;
			hc *= 257;
			hc ^= (int)(di >>> 32);
		}
		return hc;
	}

	public static int HashCode(long[] data, int off, int len) {
		if (data == null) {
			return 0;
		}
		int i = len;
		int hc = i + 1;
		while (--i >= 0) {
			long di = data[off + i];
			hc *= 257;
			hc ^= (int)di;
			hc *= 257;
			hc ^= (int)(di >>> 32);
		}
		return hc;
	}

	public static int HashCode(short[][][] shorts) {
		int hc = 0;
		for (int i = 0; i != shorts.Length; i++) {
			hc = hc * 257 + HashCode(shorts[i]);
		}
		return hc;
	}

	public static int HashCode(short[][] shorts) {
		int hc = 0;
		for (int i = 0; i != shorts.Length; i++) {
			hc = hc * 257 + HashCode(shorts[i]);
		}
		return hc;
	}

	public static int HashCode(short[] data) {
		if (data == null) {
			return 0;
		}
		int i = data.Length;
		int hc = i + 1;
		while (--i >= 0) {
			hc *= 257;
			hc ^= (data[i] & 0xff);
		}
		return hc;
	}

	public static int HashCode(object[] data) {
		if (data == null) {
			return 0;
		}
		int i = data.Length;
		int hc = i + 1;
		while (--i >= 0) {
			hc *= 257;
			hc ^= Objects.HashCode(data[i]);
		}
		return hc;
	}

	public static bool[] Clone(bool[] data) {
		return null == data ? null : ((bool[])data.Clone());
	}

	public static byte[] Clone(byte[] data) {
		return null == data ? null : ((byte[])data.Clone());
	}

	public static char[] Clone(char[] data) {
		return null == data ? null : ((char[])data.Clone());
	}

	public static int[] Clone(int[] data) {
		return null == data ? null : ((int[])data.Clone());
	}

	public static long[] Clone(long[] data) {
		return null == data ? null : ((long[])data.Clone());
	}

	public static short[] Clone(short[] data) {
		return null == data ? null : ((short[])data.Clone());
	}

	public static BigInteger[] Clone(BigInteger[] data) {
		return null == data ? null : ((BigInteger[])data.Clone());
	}

	public static byte[] Clone(byte[] data, byte[] existing) {
		if (data == null) {
			return null;
		}
		if ((existing == null) || (existing.Length != data.Length)) {
			return Clone(data);
		}
		JavaSystem.Arraycopy(data, 0, existing, 0, existing.Length);
		return existing;
	}

	public static ulong[] Clone(ulong[] data, ulong[] existing) {
		long[] data_ = ((long[])(object)data);
		long[] existing_ = ((long[])(object)existing);
		if (data_ == null) {
			return (ulong[])(object)(null);
		}
		if ((existing_ == null) || (existing_.Length != data_.Length)) {
			return (ulong[])(object)(Clone(data_));
		}
		JavaSystem.Arraycopy(data_, 0, existing_, 0, existing_.Length);
		return (ulong[])(object)(existing_);
	}

	public static byte[][] Clone(byte[][] data) {
		if (data == null) {
			return null;
		}
		byte[][] copy = new byte[data.Length][];
		for (int i = 0; i != copy.Length; i++) {
			copy[i] = Clone(data[i]);
		}
		return copy;
	}

	public static byte[][][] Clone(byte[][][] data) {
		if (data == null) {
			return null;
		}
		byte[][][] copy = new byte[data.Length][][];
		for (int i = 0; i != copy.Length; i++) {
			copy[i] = Clone(data[i]);
		}
		return copy;
	}

	public static bool[] CopyOf(bool[] original, int newLength) {
		bool[] copy = new bool[newLength];
		JavaSystem.Arraycopy(original, 0, copy, 0, JavaMath.Min(original.Length, newLength));
		return copy;
	}

	public static byte[] CopyOf(byte[] original, int newLength) {
		byte[] copy = new byte[newLength];
		JavaSystem.Arraycopy(original, 0, copy, 0, JavaMath.Min(original.Length, newLength));
		return copy;
	}

	public static char[] CopyOf(char[] original, int newLength) {
		char[] copy = new char[newLength];
		JavaSystem.Arraycopy(original, 0, copy, 0, JavaMath.Min(original.Length, newLength));
		return copy;
	}

	public static int[] CopyOf(int[] original, int newLength) {
		int[] copy = new int[newLength];
		JavaSystem.Arraycopy(original, 0, copy, 0, JavaMath.Min(original.Length, newLength));
		return copy;
	}

	public static long[] CopyOf(long[] original, int newLength) {
		long[] copy = new long[newLength];
		JavaSystem.Arraycopy(original, 0, copy, 0, JavaMath.Min(original.Length, newLength));
		return copy;
	}

	public static short[] CopyOf(short[] original, int newLength) {
		short[] copy = new short[newLength];
		JavaSystem.Arraycopy(original, 0, copy, 0, JavaMath.Min(original.Length, newLength));
		return copy;
	}

	public static BigInteger[] CopyOf(BigInteger[] original, int newLength) {
		BigInteger[] copy = new BigInteger[newLength];
		JavaSystem.Arraycopy(original, 0, copy, 0, JavaMath.Min(original.Length, newLength));
		return copy;
	}

	public static bool[] CopyOfRange(bool[] original, int from, int to) {
		int newLength = GetLength(from, to);
		bool[] copy = new bool[newLength];
		JavaSystem.Arraycopy(original, from, copy, 0, JavaMath.Min(original.Length - from, newLength));
		return copy;
	}

	/// <summary>
	/// Make a copy of a range of bytes from the passed in array. The range can extend beyond the end
	/// of the input array, in which case the returned array will be padded with zeroes.
	/// </summary>
	/// <param name="original">the array from which the data is to be copied.</param>
	/// <param name="from">the start index at which the copying should take place.</param>
	/// <param name="to">the final index of the range (exclusive).</param>
	/// <returns>a new byte array containing the range given.</returns>
	public static byte[] CopyOfRange(byte[] original, int from, int to) {
		int newLength = GetLength(from, to);
		byte[] copy = new byte[newLength];
		JavaSystem.Arraycopy(original, from, copy, 0, JavaMath.Min(original.Length - from, newLength));
		return copy;
	}

	public static char[] CopyOfRange(char[] original, int from, int to) {
		int newLength = GetLength(from, to);
		char[] copy = new char[newLength];
		JavaSystem.Arraycopy(original, from, copy, 0, JavaMath.Min(original.Length - from, newLength));
		return copy;
	}

	public static int[] CopyOfRange(int[] original, int from, int to) {
		int newLength = GetLength(from, to);
		int[] copy = new int[newLength];
		JavaSystem.Arraycopy(original, from, copy, 0, JavaMath.Min(original.Length - from, newLength));
		return copy;
	}

	public static long[] CopyOfRange(long[] original, int from, int to) {
		int newLength = GetLength(from, to);
		long[] copy = new long[newLength];
		JavaSystem.Arraycopy(original, from, copy, 0, JavaMath.Min(original.Length - from, newLength));
		return copy;
	}

	public static short[] CopyOfRange(short[] original, int from, int to) {
		int newLength = GetLength(from, to);
		short[] copy = new short[newLength];
		JavaSystem.Arraycopy(original, from, copy, 0, JavaMath.Min(original.Length - from, newLength));
		return copy;
	}

	public static BigInteger[] CopyOfRange(BigInteger[] original, int from, int to) {
		int newLength = GetLength(from, to);
		BigInteger[] copy = new BigInteger[newLength];
		JavaSystem.Arraycopy(original, from, copy, 0, JavaMath.Min(original.Length - from, newLength));
		return copy;
	}

	private static int GetLength(int from, int to) {
		int newLength = to - from;
		if (newLength < 0) {
			throw new System.ArgumentException(from + " > " + to);
		}
		return newLength;
	}

	public static byte[] Append(byte[] a, byte b) {
		if (a == null) {
			return new byte[] { b };
		}
		int length = a.Length;
		byte[] result = new byte[length + 1];
		JavaSystem.Arraycopy(a, 0, result, 0, length);
		result[length] = b;
		return result;
	}

	public static short[] Append(short[] a, short b) {
		if (a == null) {
			return new short[] { b };
		}
		int length = a.Length;
		short[] result = new short[length + 1];
		JavaSystem.Arraycopy(a, 0, result, 0, length);
		result[length] = b;
		return result;
	}

	public static int[] Append(int[] a, int b) {
		if (a == null) {
			return new int[] { b };
		}
		int length = a.Length;
		int[] result = new int[length + 1];
		JavaSystem.Arraycopy(a, 0, result, 0, length);
		result[length] = b;
		return result;
	}

	public static string[] Append(string[] a, string b) {
		if (a == null) {
			return new string[] { b };
		}
		int length = a.Length;
		string[] result = new string[length + 1];
		JavaSystem.Arraycopy(a, 0, result, 0, length);
		result[length] = b;
		return result;
	}

	public static byte[] Concatenate(byte[] a, byte[] b) {
		if (null == a) {
			// b might also be null
			return Clone(b);
		}
		if (null == b) {
			// a might also be null
			return Clone(a);
		}
		byte[] r = new byte[a.Length + b.Length];
		JavaSystem.Arraycopy(a, 0, r, 0, a.Length);
		JavaSystem.Arraycopy(b, 0, r, a.Length, b.Length);
		return r;
	}

	public static ushort[] Concatenate(ushort[] a, ushort[] b) {
		short[] a_ = ((short[])(object)a);
		short[] b_ = ((short[])(object)b);
		if (null == a_) {
			// b might also be null
			return (ushort[])(object)(Clone(b_));
		}
		if (null == b_) {
			// a might also be null
			return (ushort[])(object)(Clone(a_));
		}
		short[] r = new short[a_.Length + b_.Length];
		JavaSystem.Arraycopy(a_, 0, r, 0, a_.Length);
		JavaSystem.Arraycopy(b_, 0, r, a_.Length, b_.Length);
		return (ushort[])(object)(r);
	}

	public static byte[] Concatenate(byte[] a, byte[] b, byte[] c) {
		if (null == a) {
			return Concatenate(b, c);
		}
		if (null == b) {
			return Concatenate(a, c);
		}
		if (null == c) {
			return Concatenate(a, b);
		}
		byte[] r = new byte[a.Length + b.Length + c.Length];
		int pos = 0;
		JavaSystem.Arraycopy(a, 0, r, pos, a.Length);
		pos += a.Length;
		JavaSystem.Arraycopy(b, 0, r, pos, b.Length);
		pos += b.Length;
		JavaSystem.Arraycopy(c, 0, r, pos, c.Length);
		return r;
	}

	public static byte[] Concatenate(byte[] a, byte[] b, byte[] c, byte[] d) {
		if (null == a) {
			return Concatenate(b, c, d);
		}
		if (null == b) {
			return Concatenate(a, c, d);
		}
		if (null == c) {
			return Concatenate(a, b, d);
		}
		if (null == d) {
			return Concatenate(a, b, c);
		}
		byte[] r = new byte[a.Length + b.Length + c.Length + d.Length];
		int pos = 0;
		JavaSystem.Arraycopy(a, 0, r, pos, a.Length);
		pos += a.Length;
		JavaSystem.Arraycopy(b, 0, r, pos, b.Length);
		pos += b.Length;
		JavaSystem.Arraycopy(c, 0, r, pos, c.Length);
		pos += c.Length;
		JavaSystem.Arraycopy(d, 0, r, pos, d.Length);
		return r;
	}

	public static byte[] Concatenate(byte[][] arrays) {
		int size = 0;
		for (int i = 0; i != arrays.Length; i++) {
			size += arrays[i].Length;
		}
		byte[] rv = new byte[size];
		int offSet = 0;
		for (int i = 0; i != arrays.Length; i++) {
			JavaSystem.Arraycopy(arrays[i], 0, rv, offSet, arrays[i].Length);
			offSet += arrays[i].Length;
		}
		return rv;
	}

	public static int[] Concatenate(int[] a, int[] b) {
		if (null == a) {
			// b might also be null
			return Clone(b);
		}
		if (null == b) {
			// a might also be null
			return Clone(a);
		}
		int[] r = new int[a.Length + b.Length];
		JavaSystem.Arraycopy(a, 0, r, 0, a.Length);
		JavaSystem.Arraycopy(b, 0, r, a.Length, b.Length);
		return r;
	}

	public static byte[] Prepend(byte[] a, byte b) {
		if (a == null) {
			return new byte[] { b };
		}
		int length = a.Length;
		byte[] result = new byte[length + 1];
		JavaSystem.Arraycopy(a, 0, result, 1, length);
		result[0] = b;
		return result;
	}

	public static short[] Prepend(short[] a, short b) {
		if (a == null) {
			return new short[] { b };
		}
		int length = a.Length;
		short[] result = new short[length + 1];
		JavaSystem.Arraycopy(a, 0, result, 1, length);
		result[0] = b;
		return result;
	}

	public static int[] Prepend(int[] a, int b) {
		if (a == null) {
			return new int[] { b };
		}
		int length = a.Length;
		int[] result = new int[length + 1];
		JavaSystem.Arraycopy(a, 0, result, 1, length);
		result[0] = b;
		return result;
	}

	public static byte[] Reverse(byte[] a) {
		if (a == null) {
			return null;
		}
		int p1 = 0;
		int p2 = a.Length;
		byte[] result = new byte[p2];
		while (--p2 >= 0) {
			result[p2] = a[p1++];
		}
		return result;
	}

	public static int[] Reverse(int[] a) {
		if (a == null) {
			return null;
		}
		int p1 = 0;
		int p2 = a.Length;
		int[] result = new int[p2];
		while (--p2 >= 0) {
			result[p2] = a[p1++];
		}
		return result;
	}

	public static void Reverse(byte[] input, byte[] output) {
		int last = input.Length - 1;
		for (int i = 0; i <= last; ++i) {
			output[i] = input[last - i];
		}
	}

	public static byte[] ReverseInPlace(byte[] a) {
		if (null == a) {
			return null;
		}
		int p1 = 0;
		int p2 = a.Length - 1;
		while (p1 < p2) {
			byte t1 = a[p1];
			byte t2 = a[p2];
			a[p1++] = t2;
			a[p2--] = t1;
		}
		return a;
	}

	public static void ReverseInPlace(byte[] a, int aOff, int aLen) {
		int p1 = aOff;
		int p2 = aOff + aLen - 1;
		while (p1 < p2) {
			byte t1 = a[p1];
			byte t2 = a[p2];
			a[p1++] = t2;
			a[p2--] = t1;
		}
	}

	public static short[] ReverseInPlace(short[] a) {
		if (null == a) {
			return null;
		}
		int p1 = 0;
		int p2 = a.Length - 1;
		while (p1 < p2) {
			short t1 = a[p1];
			short t2 = a[p2];
			a[p1++] = t2;
			a[p2--] = t1;
		}
		return a;
	}

	public static int[] ReverseInPlace(int[] a) {
		if (null == a) {
			return null;
		}
		int p1 = 0;
		int p2 = a.Length - 1;
		while (p1 < p2) {
			int t1 = a[p1];
			int t2 = a[p2];
			a[p1++] = t2;
			a[p2--] = t1;
		}
		return a;
	}

	/// <summary>Iterator backed by a specific array.</summary>
	public partial class Iterator<T> : global::Org.BouncyCastle.Sharpen.Iterator<T> {
		internal readonly T[] dataArray;

		internal int position = 0;

		/// <summary>Base constructor.</summary>
		/// <param name="dataArray">array backing the iterator.</param>
		/// <remarks>Note: the array is not cloned, changes to it will affect the values returned by next().</remarks>
		public Iterator(T[] dataArray) {
			this.dataArray = dataArray;
		}

		public virtual bool HasNext() {
			return position < dataArray.Length;
		}

		public virtual T Next() {
			if (position == dataArray.Length) {
				throw new NoSuchElementException("Out of elements: " + position);
			}
			return dataArray[position++];
		}

		public virtual void Remove() {
			throw new System.NotSupportedException("Cannot remove element from an Array.");
		}
	}

	/// <summary>Fill input array by zeros</summary>
	/// <param name="data">input array</param>
	public static void Clear(byte[] data) {
		if (null != data) {
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(data, unchecked((byte)(0x00)));
		}
	}

	public static void Clear(int[] data) {
		if (null != data) {
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(data, 0);
		}
	}

	public static void Clear(long[] data) {
		if (null != data) {
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(data, 0);
		}
	}

	/// <summary>Fill input array by zeros</summary>
	/// <param name="data">input array</param>
	public static void Clear(char[] data) {
		if (null != data) {
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(data, unchecked((char)(0x00)));
		}
	}

	public static bool IsNullOrContainsNull(object[] array) {
		if (null == array) {
			return true;
		}
		int count = array.Length;
		for (int i = 0; i < count; ++i) {
			if (null == array[i]) {
				return true;
			}
		}
		return false;
	}

	public static bool IsNullOrEmpty(byte[] array) {
		return null == array || array.Length < 1;
	}

	public static bool IsNullOrEmpty(int[] array) {
		return null == array || array.Length < 1;
	}

	public static bool IsNullOrEmpty(object[] array) {
		return null == array || array.Length < 1;
	}

	public static bool SegmentsOverlap(int aOff, int aLen, int bOff, int bLen) {
		return aLen > 0 && bLen > 0 && aOff - bOff < bLen && bOff - aOff < aLen;
	}

	public static void ValidateRange(byte[] buf, int from, int to) {
		if (buf == null) {
			throw new System.ArgumentNullException(null, "'buf' cannot be null");
		}
		if ((from | (buf.Length - from) | (to - from) | (buf.Length - to)) < 0) {
			throw new System.ArgumentOutOfRangeException(null, "buf.length: " + buf.Length + ", from: " + from + ", to: " + to);
		}
	}

	public static void ValidateSegment(byte[] buf, int off, int len) {
		if (buf == null) {
			throw new System.ArgumentNullException(null, "'buf' cannot be null");
		}
		int available = buf.Length - off;
		int remaining = available - len;
		if ((off | len | available | remaining) < 0) {
			throw new System.ArgumentOutOfRangeException(null, "buf.length: " + buf.Length + ", off: " + off + ", len: " + len);
		}
	}
}
