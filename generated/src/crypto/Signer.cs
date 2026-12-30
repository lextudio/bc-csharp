namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Generic signer interface for hash based and message recovery signers.
 */
public partial interface ISigner {
	/*
	 * Initialise the signer for signing or verification.
	 *
	 * @param forSigning true if for signing, false otherwise
	 * @param param necessary parameters.
	 */
	void Init(bool forSigning, ICipherParameters param);

	/*
	 * update the internal digest with the byte b
	 */
	void Update(byte b);

	/*
	 * update the internal digest with the byte array in
	 */
	void BlockUpdate(byte[] @in, int off, int len);

	/*
	 * generate a signature for the message we've been loaded with using
	 * the key we were initialised with.
	 */
	byte[] GenerateSignature();

	/*
	 * return true if the internal state represents the signature described
	 * in the passed in array.
	 */
	bool VerifySignature(byte[] signature);

	/*
	 * reset the internal state
	 */
	void Reset();
}
