namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class XofUtilities {
	public static byte[] LeftEncode(long strLen) {
		if (strLen < 0) {
			throw new System.ArgumentException("'strLen' cannot be negative");
		}
		byte n = 1;
		long v = strLen;
		while ((v >>= 8) != 0) {
			n++;
		}
		byte[] b = new byte[(sbyte)n + 1];
		b[0] = n;
		for (int i = 1; i <= (sbyte)n; i++) {
			b[i] = (byte)(strLen >> (8 * ((sbyte)n - i)));
		}
		return b;
	}

	public static byte[] RightEncode(long strLen) {
		if (strLen < 0) {
			throw new System.ArgumentException("'strLen' cannot be negative");
		}
		byte n = 1;
		long v = strLen;
		while ((v >>= 8) != 0) {
			n++;
		}
		byte[] b = new byte[(sbyte)n + 1];
		b[(sbyte)n] = n;
		for (int i = 0; i < (sbyte)n; i++) {
			b[i] = (byte)(strLen >> (8 * ((sbyte)n - i - 1)));
		}
		return b;
	}

	internal static byte[] Encode(byte X) {
		return Arrays.Concatenate(LeftEncode(8), new byte[] { X });
	}

	internal static byte[] Encode(byte[] @in, int inOff, int len) {
		if (@in.Length == len) {
			return Arrays.Concatenate(LeftEncode(len * 8L), @in);
		}
		return Arrays.Concatenate(LeftEncode(len * 8L), Arrays.CopyOfRange(@in, inOff, inOff + len));
	}
}
