namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;

/*
 * Interface for block cipher services.
 */
public partial interface TlsBlockCipherImpl {
	/*
	 * Set the key to be used by the block cipher implementation supporting this service.
	 *
	 * @param key array holding the block cipher key.
	 * @param keyOff offset into the array the key starts at.
	 * @param keyLen length of the key in the array.
	 */
	void SetKey(byte[] key, int keyOff, int keyLen);

	/*
	 * Initialise the parameters for operator.
	 *
	 * @param iv array holding the initialization vector (IV).
	 * @param ivOff offset into the array the IV starts at.
	 * @param ivLen length of the IV in the array.
	 * @throws IOException if the parameters are inappropriate.
	 */
	void Init(byte[] iv, int ivOff, int ivLen);

	/*
	 * Perform the cipher encryption/decryption returning the output in output.
	 * <p>
	 * Note: we have to use doFinal() here as it is the only way to guarantee output from the underlying cipher.
	 * </p>
	 * @param input array holding input data to the cipher.
	 * @param inputOffset offset into input array data starts at.
	 * @param inputLength length of the input data in the array.
	 * @param output array to hold the cipher output.
	 * @param outputOffset offset into output array to start saving output.
	 * @return the amount of data written to output.
	 * @throws IOException in case of failure.
	 */
	int DoFinal(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset);

	/*
	 * Return the blocksize (in bytes) of the underlying block cipher.
	 *
	 * @return the cipher's blocksize.
	 */
	int GetBlockSize();
}
