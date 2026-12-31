namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;

/// <summary>A digest calculator, which consumes a stream of data and computes a digest value over it.</summary>
public partial interface IPgpDigestCalculator {
	/// <summary>
	/// Return the <see cref="IHashAlgorithmTags">algorithm number</see> representing the digest implemented by
	/// this calculator.
	/// </summary>
	/// <value>the hash algorithm number</value>
	int Algorithm { get; }

	/// <summary>
	/// Returns a stream that will accept data for the purpose of calculating a digest. Use
	/// org.bouncycastle.util.io.TeeOutputStream if you want to accumulate the data on the fly as
	/// well.
	/// </summary>
	/// <value>an OutputStream that data to be digested can be written to.</value>
	OutputStream OutputStream { get; }

	/// <summary>Return the digest calculated on what has been written to the calculator's output stream.</summary>
	/// <value>a digest.</value>
	byte[] Digest { get; }

	/// <summary>Reset the underlying digest calculator</summary>
	void Reset();
}
