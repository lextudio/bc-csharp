namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Encode and decode byte arrays (typically from binary to 7-bit ASCII
/// encodings).
/// </summary>
public partial interface IEncoder {
	/// <summary>Return the expected output length of the encoding.</summary>
	/// <param name="inputLength">the input length of the data.</param>
	/// <returns>the output length of an encoding.</returns>
	int GetEncodedLength(int inputLength) {
		throw new System.NotSupportedException();
	}

	/// <summary>
	/// Return the maximum expected output length of a decoding. If padding
	/// is present the value returned will be greater than the decoded data length.
	/// </summary>
	/// <param name="inputLength">the input length of the encoded data.</param>
	/// <returns>the upper bound of the output length of a decoding.</returns>
	int GetMaxDecodedLength(int inputLength) {
		throw new System.NotSupportedException();
	}

	int Encode(byte[] data, int off, int length, System.IO.Stream @out);

	int Decode(byte[] data, int off, int length, System.IO.Stream @out);

	int Decode(string data, OutputStream @out);
}
