namespace Org.BouncyCastle.Crypto.Commitments;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Commitment = Org.BouncyCastle.Crypto.Commitment;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ICommitter = Org.BouncyCastle.Crypto.ICommitter;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * A basic hash-committer as described in "Making Mix Nets Robust for Electronic Voting by Randomized Partial Checking",
 * by Jakobsson, Juels, and Rivest (11th Usenix Security Symposium, 2002).
 * <p>
 * Use this class if you can enforce fixed length for messages. If you need something more general, use the GeneralHashCommitter.
 * </p>
 */
public partial class HashCommitter : ICommitter {
	private readonly IDigest digest;

	private readonly int byteLength;

	private readonly SecureRandom random;

	/*
	 * Base Constructor. The maximum message length that can be committed to is half the length of the internal
	 * block size for the digest (ExtendedDigest.getBlockLength()).
	 *
	 * @param digest digest to use for creating commitments.
	 * @param random source of randomness for generating secrets.
	 */
	public HashCommitter(IExtendedDigest digest, SecureRandom random) {
		this.digest = digest;
		this.byteLength = digest.GetByteLength();
		this.random = random;
	}

	/*
	 * Generate a commitment for the passed in message.
	 *
	 * @param message the message to be committed to,
	 * @return a Commitment
	 */
	public virtual Commitment Commit(byte[] message) {
		if (message.Length > byteLength / 2) {
			throw new DataLengthException("Message to be committed to too large for digest.");
		}
		byte[] w = new byte[byteLength - message.Length];
		random.NextBytes(w);
		return new Commitment(w, CalculateCommitment(w, message));
	}

	/*
	 * Return true if the passed in commitment represents a commitment to the passed in message.
	 *
	 * @param commitment a commitment previously generated.
	 * @param message the message that was expected to have been committed to.
	 * @return true if commitment matches message, false otherwise.
	 */
	public virtual bool IsRevealed(Commitment commitment, byte[] message) {
		if (message.Length + commitment.GetSecret().Length != byteLength) {
			throw new DataLengthException("Message and witness secret lengths do not match.");
		}
		byte[] calcCommitment = CalculateCommitment(commitment.GetSecret(), message);
		return Arrays.ConstantTimeAreEqual(commitment.GetCommitment(), calcCommitment);
	}

	private byte[] CalculateCommitment(byte[] w, byte[] message) {
		byte[] commitment = new byte[digest.GetDigestSize()];
		digest.BlockUpdate(w, 0, w.Length);
		digest.BlockUpdate(message, 0, message.Length);
		digest.DoFinal(commitment, 0);
		return commitment;
	}
}
