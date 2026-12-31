namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>Block cipher engines are expected to conform to this interface.</summary>
public partial interface IBlockCipher {
	/// <summary>Initialise the cipher.</summary>
	/// <param name="forEncryption">
	/// if true the cipher is initialised for
	///  encryption, if false for decryption.
	/// </param>
	/// <param name="params">the key and other data required by the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	void Init(bool forEncryption, ICipherParameters @params);

	/// <summary>Return the name of the algorithm the cipher implements.</summary>
	/// <returns>the name of the algorithm the cipher implements.</returns>
	string AlgorithmName { get; }

	/// <summary>Return the block size for this cipher (in bytes).</summary>
	/// <returns>the block size for this cipher in bytes.</returns>
	int GetBlockSize();

	/// <summary>
	/// Process one block of input from the array in and write it to
	/// the out array.
	/// </summary>
	/// <param name="input">the array containing the input data.</param>
	/// <param name="inOff">offset into the in array the data starts at.</param>
	/// <param name="output">the array the output data will be copied into.</param>
	/// <param name="outOff">the offset into the out array the output will start at.</param>
	/// <exception cref="DataLengthException">
	/// if there isn't enough data in input , or
	/// space in out.
	/// </exception>
	/// <returns>the number of bytes processed and produced.</returns>
	/// <remarks>Throws <c>IllegalStateException</c> if the cipher isn't initialised.</remarks>
	int ProcessBlock(byte[] input, int inOff, byte[] output, int outOff);

	/// <summary>
	/// Reset the cipher. After resetting the cipher is in the same state
	/// as it was after the last init (if there was one).
	/// </summary>
	void Reset() {
	}
}
