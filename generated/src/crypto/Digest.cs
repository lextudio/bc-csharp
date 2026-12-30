namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * interface that a message digest conforms to.
 */
public partial interface IDigest {
	/*
	 * return the algorithm name
	 *
	 * @return the algorithm name
	 */
	string AlgorithmName { get; }

	/*
	 * return the size, in bytes, of the digest produced by this message digest.
	 *
	 * @return the size, in bytes, of the digest produced by this message digest.
	 */
	int GetDigestSize();

	/*
	 * update the message digest with a single byte.
	 *
	 * @param in the input byte to be entered.
	 */
	void Update(byte @in);

	/*
	 * update the message digest with a block of bytes.
	 *
	 * @param in the byte array containing the data.
	 * @param inOff the offset into the byte array where the data starts.
	 * @param len the length of the data.
	 */
	void BlockUpdate(byte[] @in, int inOff, int len);

	/*
	 * close the digest, producing the final digest value. The doFinal
	 * call leaves the digest reset.
	 *
	 * @param out the array the digest is to be copied into.
	 * @param outOff the offset into the out array the digest is to start at.
	 */
	int DoFinal(byte[] @out, int outOff);

	/*
	 * reset the digest back to it's initial state.
	 */
	void Reset();
}
