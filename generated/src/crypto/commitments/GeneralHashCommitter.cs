namespace Org.BouncyCastle.Crypto.Commitments;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Commitment = Org.BouncyCastle.Crypto.Commitment;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ICommitter = Org.BouncyCastle.Crypto.ICommitter;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// A basic hash-committer based on the one described in "Making Mix Nets Robust for Electronic Voting by Randomized Partial Checking",
/// by Jakobsson, Juels, and Rivest (11th Usenix Security Symposium, 2002).
/// </summary>
/// <remarks>
/// The algorithm used by this class differs from the one given in that it includes the length of the message in the hash calculation.
/// </remarks>
public partial class GeneralHashCommitter : ICommitter {
	private readonly IDigest digest;

	private readonly int byteLength;

	private readonly SecureRandom random;

	/// <summary>
	/// Base Constructor. The maximum message length that can be committed to is half the length of the internal
	/// block size for the digest (ExtendedDigest.getBlockLength()).
	/// </summary>
	/// <param name="digest">digest to use for creating commitments.</param>
	/// <param name="random">source of randomness for generating secrets.</param>
	public GeneralHashCommitter(IExtendedDigest digest, SecureRandom random) {
		this.digest = digest;
		this.byteLength = digest.ByteLength;
		this.random = random;
	}

	/// <summary>Generate a commitment for the passed in message.</summary>
	/// <param name="message">the message to be committed to,</param>
	/// <returns>a Commitment</returns>
	public virtual Commitment Commit(byte[] message) {
		if (message.Length > byteLength / 2) {
			throw new DataLengthException("Message to be committed to too large for digest.");
		}
		byte[] w = new byte[byteLength - message.Length];
		random.NextBytes(w);
		return new Commitment(w, CalculateCommitment(w, message));
	}

	/// <summary>Return true if the passed in commitment represents a commitment to the passed in message.</summary>
	/// <param name="commitment">a commitment previously generated.</param>
	/// <param name="message">the message that was expected to have been committed to.</param>
	/// <returns>true if commitment matches message, false otherwise.</returns>
	public virtual bool IsRevealed(Commitment commitment, byte[] message) {
		if (message.Length + commitment.Secret.Length != byteLength) {
			throw new DataLengthException("Message and witness secret lengths do not match.");
		}
		byte[] calcCommitment = CalculateCommitment(commitment.Secret, message);
		return Arrays.ConstantTimeAreEqual(commitment.GetCommitment(), calcCommitment);
	}

	private byte[] CalculateCommitment(byte[] w, byte[] message) {
		byte[] commitment = new byte[digest.GetDigestSize()];
		digest.BlockUpdate(w, 0, w.Length);
		digest.BlockUpdate(message, 0, message.Length);
		digest.Update((byte)(message.Length >>> 8));
		digest.Update((byte)message.Length);
		digest.DoFinal(commitment, 0);
		return commitment;
	}
}
