namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Utility class for converting Base32 data to bytes and back again.
 */
public partial class Base32 {
	private static readonly IEncoder encoder = new Base32Encoder();

	public static string ToBase32String(byte[] data) {
		return ToBase32String(data, 0, data.Length);
	}

	public static string ToBase32String(byte[] data, int off, int length) {
		byte[] encoded = Encode(data, off, length);
		return Strings.FromByteArray(encoded);
	}

	/*
	 * encode the input data producing a base 32 encoded byte array.
	 *
	 * @return a byte array containing the base 32 encoded data.
	 */
	public static byte[] Encode(byte[] data) {
		return Encode(data, 0, data.Length);
	}

	/*
	 * encode the input data producing a base 32 encoded byte array.
	 *
	 * @return a byte array containing the base 32 encoded data.
	 */
	public static byte[] Encode(byte[] data, int off, int length) {
		int len = encoder.GetEncodedLength(length);
		ByteArrayOutputStream bOut = new ByteArrayOutputStream(len);
		try {
			encoder.Encode(data, off, length, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new EncoderException("exception encoding base32 string: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/*
	 * Encode the byte data to base 32 writing it to the given output stream.
	 *
	 * @return the number of bytes produced.
	 */
	public static int Encode(byte[] data, OutputStream @out) {
		return encoder.Encode(data, 0, data.Length, @out);
	}

	/*
	 * Encode the byte data to base 32 writing it to the given output stream.
	 *
	 * @return the number of bytes produced.
	 */
	public static int Encode(byte[] data, int off, int length, OutputStream @out) {
		return encoder.Encode(data, off, length, @out);
	}

	/*
	 * decode the base 32 encoded input data. It is assumed the input data is valid.
	 *
	 * @return a byte array representing the decoded data.
	 */
	public static byte[] Decode(byte[] data) {
		int len = data.Length / 8 * 5;
		ByteArrayOutputStream bOut = new ByteArrayOutputStream(len);
		try {
			encoder.Decode(data, 0, data.Length, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("unable to decode base32 data: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/*
	 * decode the base 32 encoded String data - whitespace will be ignored.
	 *
	 * @return a byte array representing the decoded data.
	 */
	public static byte[] Decode(string data) {
		int len = data.Length / 8 * 5;
		ByteArrayOutputStream bOut = new ByteArrayOutputStream(len);
		try {
			encoder.Decode(data, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("unable to decode base32 string: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/*
	 * decode the base 32 encoded String data writing it to the given output stream,
	 * whitespace characters will be ignored.
	 *
	 * @return the number of bytes produced.
	 */
	public static int Decode(string data, OutputStream @out) {
		return encoder.Decode(data, @out);
	}

	/*
	 * Decode to an output stream;
	 *
	 * @param base32Data       The source data.
	 * @param start            Start position.
	 * @param length           the length.
	 * @param out The output stream to write to.
	 */
	public static int Decode(byte[] base32Data, int start, int length, OutputStream @out) {
		try {
			return encoder.Decode(base32Data, start, length, @out);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("unable to decode base32 data: " + e.Message, e);
		}
	}
}
