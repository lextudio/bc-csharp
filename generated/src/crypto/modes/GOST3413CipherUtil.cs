namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>Some methods for GOST 3412 cipher algorithm</summary>
internal partial class Gost3413CipherUtil {
	/// <summary>copy first size elements from from</summary>
	/// <param name="from">source array</param>
	/// <param name="size">size of new array</param>
	public static byte[] MSB(byte[] from, int size) {
		return Arrays.CopyOf(from, size);
	}

	/// <summary>copy last size elements from from</summary>
	/// <param name="from">source array</param>
	/// <param name="size">size of new array</param>
	public static byte[] LSB(byte[] from, int size) {
		byte[] result = new byte[size];
		JavaSystem.Arraycopy(from, from.Length - size, result, 0, size);
		return result;
	}

	/// <summary>componentwise addition modulo 2 (XOR)</summary>
	/// <param name="in">clear text</param>
	/// <param name="gamma">gamma parameter</param>
	public static byte[] Sum(byte[] @in, byte[] gamma) {
		byte[] @out = new byte[@in.Length];
		for (int i = 0; i < @in.Length; i++) {
			@out[i] = (byte)((sbyte)@in[i] ^ (sbyte)gamma[i]);
		}
		return @out;
	}

	/// <summary>copy from input array size bytes with offset</summary>
	/// <param name="input">input byte array</param>
	/// <param name="size">count bytes to copy</param>
	/// <param name="offset">inputs offset</param>
	public static byte[] CopyFromInput(byte[] input, int size, int offset) {
		if (input.Length < (size + offset)) {
			size = input.Length - offset;
		}
		byte[] newIn = new byte[size];
		JavaSystem.Arraycopy(input, offset, newIn, 0, size);
		return newIn;
	}
}
