namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Interface for message digest, or hash, services.
 */
public partial interface TlsHash {
	/*
	 * Update the hash with the passed in input.
	 *
	 * @param input input array containing the data.
	 * @param inOff offset into the input array the input starts at.
	 * @param length the length of the input data.
	 */
	void Update(byte[] input, int inOff, int length);

	/*
	 * Return calculated hash for any input passed in.
	 *
	 * @return the hash value.
	 */
	byte[] CalculateHash();

	/*
	 * Return a clone of this hash object representing its current state.
	 *
	 * @return a clone of the current hash.
	 */
	TlsHash CloneHash();

	/*
	 * Reset the hash underlying this service.
	 */
	void Reset();
}
