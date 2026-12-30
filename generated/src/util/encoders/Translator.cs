namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/*
 * General interface for a translator.
 */
public partial interface ITranslator {
	/*
	 * size of the output block on encoding produced by getDecodedBlockSize()
	 * bytes.
	 */
	int GetEncodedBlockSize();

	int Encode(byte[] @in, int inOff, int length, byte[] @out, int outOff);

	/*
	 * size of the output block on decoding produced by getEncodedBlockSize()
	 * bytes.
	 */
	int GetDecodedBlockSize();

	int Decode(byte[] @in, int inOff, int length, byte[] @out, int outOff);
}
