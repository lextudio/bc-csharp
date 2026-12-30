namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface describing an entropy source for a DRBG.
 */
public partial interface IEntropySource {
	/*
	 * Return whether or not this entropy source is regarded as prediction resistant.
	 *
	 * @return true if it is, false otherwise.
	 */
	bool IsPredictionResistant { get; }

	/*
	 * Return a byte array of entropy.
	 *
	 * @return  entropy bytes.
	 */
	byte[] GetEntropy();

	/*
	 * Return the number of bits of entropy this source can produce.
	 *
	 * @return size in bits of the return value of getEntropy.
	 */
	int EntropySize { get; }
}
