namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/*
 * Encode and decode byte arrays (typically from binary to 7-bit ASCII
 * encodings).
 */
public partial interface IEncoder {
	/*
	 * Return the expected output length of the encoding.
	 *
	 * @param inputLength the input length of the data.
	 * @return the output length of an encoding.
	 */
	int GetEncodedLength(int inputLength) {
		throw new System.NotSupportedException();
	}

	/*
	 * Return the maximum expected output length of a decoding. If padding
	 * is present the value returned will be greater than the decoded data length.
	 *
	 * @param inputLength the input length of the encoded data.
	 * @return the upper bound of the output length of a decoding.
	 */
	int GetMaxDecodedLength(int inputLength) {
		throw new System.NotSupportedException();
	}

	int Encode(byte[] data, int off, int length, System.IO.Stream @out);

	int Decode(byte[] data, int off, int length, System.IO.Stream @out);

	int Decode(string data, OutputStream @out);
}
