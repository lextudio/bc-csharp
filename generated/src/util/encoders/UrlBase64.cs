namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/*
 * Convert binary data to and from UrlBase64 encoding.  This is identical to
 * Base64 encoding, except that the padding character is "." and the other
 * non-alphanumeric characters are "-" and "_" instead of "+" and "/".
 * <p>
 * The purpose of UrlBase64 encoding is to provide a compact encoding of binary
 * data that is safe for use as an URL parameter. Base64 encoding does not
 * produce encoded values that are safe for use in URLs, since "/" can be
 * interpreted as a path delimiter; "+" is the encoded form of a space; and
 * "=" is used to separate a name from the corresponding value in an URL
 * parameter.
 */
public partial class UrlBase64 {
	private static readonly IEncoder encoder = new UrlBase64Encoder();

	/*
	 * Encode the input data producing a URL safe base 64 encoded byte array.
	 *
	 * @return a byte array containing the URL safe base 64 encoded data.
	 */
	public static byte[] Encode(byte[] data) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		try {
			encoder.Encode(data, 0, data.Length, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new EncoderException("exception encoding URL safe base64 data: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/*
	 * Encode the byte data writing it to the given output stream.
	 *
	 * @return the number of bytes produced.
	 */
	public static int Encode(byte[] data, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return encoder.Encode(data, 0, data.Length, out_);
	}

	/*
	 * Decode the URL safe base 64 encoded input data - white space will be ignored.
	 *
	 * @return a byte array representing the decoded data.
	 */
	public static byte[] Decode(byte[] data) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		try {
			encoder.Decode(data, 0, data.Length, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("exception decoding URL safe base64 string: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/*
	 * decode the URL safe base 64 encoded byte data writing it to the given output stream,
	 * whitespace characters will be ignored.
	 *
	 * @return the number of bytes produced.
	 */
	public static int Decode(byte[] data, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return encoder.Decode(data, 0, data.Length, out_);
	}

	/*
	 * decode the URL safe base 64 encoded String data - whitespace will be ignored.
	 *
	 * @return a byte array representing the decoded data.
	 */
	public static byte[] Decode(string data) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		try {
			encoder.Decode(data, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("exception decoding URL safe base64 string: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/*
	 * Decode the URL safe base 64 encoded String data writing it to the given output stream,
	 * whitespace characters will be ignored.
	 *
	 * @return the number of bytes produced.
	 */
	public static int Decode(string data, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return encoder.Decode(data, out_);
	}
}
