namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * General holding class for a commitment.
 */
public partial class Commitment {
	private readonly byte[] secret;

	private readonly byte[] commitment;

	/*
	 * Base constructor.
	 *
	 * @param secret  an encoding of the secret required to reveal the commitment.
	 * @param commitment  an encoding of the sealed commitment.
	 */
	public Commitment(byte[] secret, byte[] commitment) {
		this.secret = secret;
		this.commitment = commitment;
	}

	/*
	 * The secret required to reveal the commitment.
	 *
	 * @return an encoding of the secret associated with the commitment.
	 */
	public virtual byte[] GetSecret() {
		return secret;
	}

	/*
	 * The sealed commitment.
	 *
	 * @return an encoding of the sealed commitment.
	 */
	public virtual byte[] GetCommitment() {
		return commitment;
	}
}
