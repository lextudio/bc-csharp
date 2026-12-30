namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * General interface fdr classes that produce and validate commitments.
 */
public partial interface ICommitter {
	/*
	 * Generate a commitment for the passed in message.
	 *
	 * @param message the message to be committed to,
	 * @return a Commitment
	 */
	Commitment Commit(byte[] message);

	/*
	 * Return true if the passed in commitment represents a commitment to the passed in maessage.
	 *
	 * @param commitment a commitment previously generated.
	 * @param message the message that was expected to have been committed to.
	 * @return true if commitment matches message, false otherwise.
	 */
	bool IsRevealed(Commitment commitment, byte[] message);
}
