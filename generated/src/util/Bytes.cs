namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;
using Nat = Org.BouncyCastle.Math.Raw.Nat;

/// <summary>Utility methods and constants for bytes.</summary>
public partial class Bytes {
	public const int BYTES = 1;

	public const int Size = Byte.SIZE;

	public static void CMov(int len, int cond, byte[] x, byte[] z) {
		int m0 = unchecked((int)(Nat.CZero(unchecked((uint)(cond)))));
		int m1 = ~m0;
		for (int i = 0; i < len; ++i) {
			int x_i = (sbyte)x[i];
			int z_i = (sbyte)z[i];
			z[i] = (byte)((z_i & m0) | (x_i & m1));
		}
	}

	public static void CMov(int len, int cond, byte[] x, int xOff, byte[] z, int zOff) {
		int m0 = unchecked((int)(Nat.CZero(unchecked((uint)(cond)))));
		int m1 = ~m0;
		for (int i = 0; i < len; ++i) {
			int x_i = (sbyte)x[xOff + i];
			int z_i = (sbyte)z[zOff + i];
			z[zOff + i] = (byte)((z_i & m0) | (x_i & m1));
		}
	}

	public static void Xor(int len, byte[] x, byte[] y, byte[] z) {
		for (int i = 0; i < len; ++i) {
			z[i] = (byte)((sbyte)x[i] ^ (sbyte)y[i]);
		}
	}

	public static void Xor(int len, byte[] x, int xOff, byte[] y, byte[] z, int zOff) {
		for (int i = 0; i < len; ++i) {
			z[zOff++] = (byte)((sbyte)x[xOff++] ^ (sbyte)y[i]);
		}
	}

	public static void Xor(int len, byte[] x, int xOff, byte[] y, int yOff, byte[] z, int zOff) {
		for (int i = 0; i < len; ++i) {
			z[zOff + i] = (byte)((sbyte)x[xOff + i] ^ (sbyte)y[yOff + i]);
		}
	}

	public static void Xor(int len, byte[] x, byte[] y, byte[] z, int zOff) {
		for (int i = 0; i < len; ++i) {
			z[zOff++] = (byte)((sbyte)x[i] ^ (sbyte)y[i]);
		}
	}

	public static void Xor(int len, byte[] x, byte[] y, int yOff, byte[] z, int zOff) {
		for (int i = 0; i < len; ++i) {
			z[zOff++] = (byte)((sbyte)x[i] ^ (sbyte)y[yOff++]);
		}
	}

	public static void XorTo(int len, byte[] x, byte[] z) {
		for (int i = 0; i < len; ++i) {
			z[i] ^= x[i];
		}
	}

	public static void XorTo(int len, byte[] x, int xOff, byte[] z) {
		for (int i = 0; i < len; ++i) {
			z[i] ^= x[xOff++];
		}
	}

	public static void XorTo(int len, byte[] x, int xOff, byte[] z, int zOff) {
		for (int i = 0; i < len; ++i) {
			z[zOff + i] ^= x[xOff + i];
		}
	}

	public static byte RotateLeft(byte b, int distance) {
		int v = b & 0xFF;
		distance &= 7;
		return (byte)((v << distance) | (v >>> (8 - distance)));
	}
}
