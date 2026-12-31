namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>interface that a message digest conforms to.</summary>
public partial interface IDigest {
	/// <summary>return the algorithm name</summary>
	/// <returns>the algorithm name</returns>
	string AlgorithmName { get; }

	/// <summary>return the size, in bytes, of the digest produced by this message digest.</summary>
	/// <returns>the size, in bytes, of the digest produced by this message digest.</returns>
	int GetDigestSize();

	/// <summary>update the message digest with a single byte.</summary>
	/// <param name="in">the input byte to be entered.</param>
	void Update(byte @in);

	/// <summary>update the message digest with a block of bytes.</summary>
	/// <param name="in">the byte array containing the data.</param>
	/// <param name="inOff">the offset into the byte array where the data starts.</param>
	/// <param name="len">the length of the data.</param>
	void BlockUpdate(byte[] @in, int inOff, int len);

	/// <summary>
	/// close the digest, producing the final digest value. The doFinal
	/// call leaves the digest reset.
	/// </summary>
	/// <param name="out">the array the digest is to be copied into.</param>
	/// <param name="outOff">the offset into the out array the digest is to start at.</param>
	int DoFinal(byte[] @out, int outOff);

	/// <summary>reset the digest back to it's initial state.</summary>
	void Reset();
}
