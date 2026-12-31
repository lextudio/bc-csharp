namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>Utility class for converting hex data to bytes and back again.</summary>
public partial class Hex {
	private static readonly HexEncoder encoder = new HexEncoder();

	public static string ToHexString(byte[] data) {
		return ToHexString(data, 0, data.Length);
	}

	public static string ToHexString(byte[] data, int off, int length) {
		byte[] encoded = Encode(data, off, length);
		return Strings.FromByteArray(encoded);
	}

	/// <summary>encode the input data producing a Hex encoded byte array.</summary>
	/// <returns>a byte array containing the Hex encoded data.</returns>
	public static byte[] Encode(byte[] data) {
		return Encode(data, 0, data.Length);
	}

	/// <summary>encode the input data producing a Hex encoded byte array.</summary>
	/// <returns>a byte array containing the Hex encoded data.</returns>
	public static byte[] Encode(byte[] data, int off, int length) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		try {
			encoder.Encode(data, off, length, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new EncoderException("exception encoding Hex string: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/// <summary>Hex encode the byte data writing it to the given output stream.</summary>
	/// <returns>the number of bytes produced.</returns>
	public static int Encode(byte[] data, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return encoder.Encode(data, 0, data.Length, out_);
	}

	/// <summary>Hex encode the byte data writing it to the given output stream.</summary>
	/// <returns>the number of bytes produced.</returns>
	public static int Encode(byte[] data, int off, int length, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return encoder.Encode(data, off, length, out_);
	}

	/// <summary>decode the Hex encoded input data. It is assumed the input data is valid.</summary>
	/// <returns>a byte array representing the decoded data.</returns>
	public static byte[] Decode(byte[] data) {
		return Decode(data, 0, data.Length);
	}

	/// <summary>decode the Hex encoded input data. It is assumed the input data is valid.</summary>
	/// <returns>a byte array representing the decoded data.</returns>
	public static byte[] Decode(byte[] data, int off, int length) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream(length / 2);
		try {
			encoder.Decode(data, off, length, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("exception decoding Hex data: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/// <summary>decode the Hex encoded String data - whitespace will be ignored.</summary>
	/// <returns>a byte array representing the decoded data.</returns>
	public static byte[] Decode(string data) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		try {
			encoder.Decode(data, bOut);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("exception decoding Hex string: " + e.Message, e);
		}
		return bOut.ToByteArray();
	}

	/// <summary>
	/// decode the Hex encoded String data writing it to the given output stream,
	/// whitespace characters will be ignored.
	/// </summary>
	/// <returns>the number of bytes produced.</returns>
	public static int Decode(string data, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		return encoder.Decode(data, out_);
	}

	/// <summary>
	/// Decode the hexadecimal-encoded string strictly i.e. any non-hexadecimal characters will be
	/// considered an error.
	/// </summary>
	/// <returns>a byte array representing the decoded data.</returns>
	public static byte[] DecodeStrict(string str) {
		try {
			return encoder.DecodeStrict(str, 0, str.Length);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("exception decoding Hex string: " + e.Message, e);
		}
	}

	/// <summary>
	/// Decode the hexadecimal-encoded string strictly i.e. any non-hexadecimal characters will be
	/// considered an error.
	/// </summary>
	/// <returns>a byte array representing the decoded data.</returns>
	public static byte[] DecodeStrict(string str, int off, int len) {
		try {
			return encoder.DecodeStrict(str, off, len);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new DecoderException("exception decoding Hex string: " + e.Message, e);
		}
	}
}
