namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>General interface fdr classes that produce and validate commitments.</summary>
public partial interface ICommitter {
	/// <summary>Generate a commitment for the passed in message.</summary>
	/// <param name="message">the message to be committed to,</param>
	/// <returns>a Commitment</returns>
	Commitment Commit(byte[] message);

	/// <summary>Return true if the passed in commitment represents a commitment to the passed in maessage.</summary>
	/// <param name="commitment">a commitment previously generated.</param>
	/// <param name="message">the message that was expected to have been committed to.</param>
	/// <returns>true if commitment matches message, false otherwise.</returns>
	bool IsRevealed(Commitment commitment, byte[] message);
}
