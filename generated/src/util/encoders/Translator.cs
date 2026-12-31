namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/// <summary>General interface for a translator.</summary>
public partial interface ITranslator {
	/// <summary>
	/// size of the output block on encoding produced by getDecodedBlockSize()
	/// bytes.
	/// </summary>
	int EncodedBlockSize { get; }

	int Encode(byte[] @in, int inOff, int length, byte[] @out, int outOff);

	/// <summary>
	/// size of the output block on decoding produced by getEncodedBlockSize()
	/// bytes.
	/// </summary>
	int DecodedBlockSize { get; }

	int Decode(byte[] @in, int inOff, int length, byte[] @out, int outOff);
}
