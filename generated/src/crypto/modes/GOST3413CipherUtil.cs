namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Some methods for GOST 3412 cipher algorithm
 */
internal partial class Gost3413CipherUtil {
	/*
	 * copy first <b>size</b> elements from <b>from</b>
	 *
	 * @param from source array
	 * @param size size of new array
	 * @return
	 */
	public static byte[] MSB(byte[] from, int size) {
		return Arrays.CopyOf(from, size);
	}

	/*
	 * copy last <b>size</b> elements from <b>from</b>
	 *
	 * @param from source array
	 * @param size size of new array
	 * @return
	 */
	public static byte[] LSB(byte[] from, int size) {
		byte[] result = new byte[size];
		JavaSystem.Arraycopy(from, from.Length - size, result, 0, size);
		return result;
	}

	/*
	 * componentwise addition modulo 2 (XOR)
	 *
	 * @param in    clear text
	 * @param gamma gamma parameter
	 * @return
	 */
	public static byte[] Sum(byte[] @in, byte[] gamma) {
		byte[] @out = new byte[@in.Length];
		for (int i = 0; i < @in.Length; i++) {
			@out[i] = (byte)((sbyte)@in[i] ^ (sbyte)gamma[i]);
		}
		return @out;
	}

	/*
	 * copy from <b>input</b> array <b>size</b> bytes with <b>offset</b>
	 *
	 * @param input  input byte array
	 * @param size   count bytes to copy
	 * @param offset <b>inputs</b> offset
	 * @return
	 */
	public static byte[] CopyFromInput(byte[] input, int size, int offset) {
		if (input.Length < (size + offset)) {
			size = input.Length - offset;
		}
		byte[] newIn = new byte[size];
		JavaSystem.Arraycopy(input, offset, newIn, 0, size);
		return newIn;
	}
}
