namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>Utility class for converting Base64 data to bytes and back again.</summary>
public partial class Base64 {
	private static readonly IEncoder encoder = new Base64Encoder();

	public static string ToBase64String(byte[] data) {
		return ToBase64String(data, 0, data.Length);
	}

	public static string ToBase64String(byte[] data, int off, int length) {
		byte[] encoded = Encode(data, off, length);
		return Strings.FromByteArray(encoded);
	}

	/// <summary>encode the input data producing a base 64 encoded byte array.</summary>
	/// <returns>a byte array containing the base 64 encoded data.</returns>
	public static byte[] Encode(byte[] data) {
		return Encode(data, 0, data.Length);
	}

	/// <summary>encode the input data producing a base 64 encoded byte array.</summary>
	/// <returns>a byte array containing the base 64 encoded data.</returns>
	public static byte[] Encode(byte[] data, int off, int length) {
		int len = encoder.GetEncodedLength(length);
		ByteArrayOutputStream bOut = new ByteArrayOutputStream(len);
		try {
			encoder.Encode(data, off, length, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new EncoderException("exception encoding base64 string: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/// <summary>Encode the byte data to base 64 writing it to the given output stream.</summary>
	/// <returns>the number of bytes produced.</returns>
	public static int Encode(byte[] data, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return encoder.Encode(data, 0, data.Length, out_);
	}

	/// <summary>Encode the byte data to base 64 writing it to the given output stream.</summary>
	/// <returns>the number of bytes produced.</returns>
	public static int Encode(byte[] data, int off, int length, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return encoder.Encode(data, off, length, out_);
	}

	/// <summary>decode the base 64 encoded input data. It is assumed the input data is valid.</summary>
	/// <returns>a byte array representing the decoded data.</returns>
	public static byte[] Decode(byte[] data) {
		return Decode(data, 0, data.Length);
	}

	/// <summary>decode the base 64 encoded input data. It is assumed the input data is valid.</summary>
	/// <returns>a byte array representing the decoded data.</returns>
	public static byte[] Decode(byte[] data, int off, int length) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream(length / 4 * 3);
		try {
			encoder.Decode(data, off, length, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("unable to decode base64 data: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/// <summary>decode the base 64 encoded String data - whitespace will be ignored.</summary>
	/// <returns>a byte array representing the decoded data.</returns>
	public static byte[] Decode(string data) {
		int len = data.Length / 4 * 3;
		ByteArrayOutputStream bOut = new ByteArrayOutputStream(len);
		try {
			encoder.Decode(data, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("unable to decode base64 string: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/// <summary>
	/// decode the base 64 encoded String data writing it to the given output stream,
	/// whitespace characters will be ignored.
	/// </summary>
	/// <returns>the number of bytes produced.</returns>
	public static int Decode(string data, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return encoder.Decode(data, out_);
	}

	/// <summary>Decode to an output stream;</summary>
	/// <param name="base64Data">The source data.</param>
	/// <param name="start">Start position.</param>
	/// <param name="length">the length.</param>
	/// <param name="out">The output stream to write to.</param>
	public static int Decode(byte[] base64Data, int start, int length, OutputStream @out) {
		try {
			return encoder.Decode(base64Data, start, length, @out);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("unable to decode base64 data: " + e.Message, e);
		}
	}
}
