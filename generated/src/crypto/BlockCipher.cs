namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Block cipher engines are expected to conform to this interface.
 */
public partial interface IBlockCipher {
	/*
	 * Initialise the cipher.
	 *
	 * @param forEncryption if true the cipher is initialised for
	 *  encryption, if false for decryption.
	 * @param params the key and other data required by the cipher.
	 * @throws IllegalArgumentException if the params argument is
	 * inappropriate.
	 */
	void Init(bool forEncryption, ICipherParameters @params);

	/*
	 * Return the name of the algorithm the cipher implements.
	 *
	 * @return the name of the algorithm the cipher implements.
	 */
	string AlgorithmName { get; }

	/*
	 * Return the block size for this cipher (in bytes).
	 *
	 * @return the block size for this cipher in bytes.
	 */
	int GetBlockSize();

	/*
	 * Process one block of input from the array in and write it to
	 * the out array.
	 *
	 * @param input the array containing the input data.
	 * @param inOff offset into the in array the data starts at.
	 * @param output the array the output data will be copied into.
	 * @param outOff the offset into the out array the output will start at.
	 * @throws DataLengthException if there isn't enough data in input , or
	 * space in out.
	 * @throws IllegalStateException if the cipher isn't initialised.
	 * @return the number of bytes processed and produced.
	 */
	int ProcessBlock(byte[] input, int inOff, byte[] output, int outOff);

	/*
	 * Reset the cipher. After resetting the cipher is in the same state
	 * as it was after the last init (if there was one).
	 */
	void Reset() {
	}
}
