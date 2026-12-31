namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Ciphers producing a key stream which can be reset to particular points in the stream implement this.
/// </summary>
public partial interface ISkippingCipher {
	/// <summary>Skip numberOfBytes forwards, or backwards.</summary>
	/// <param name="numberOfBytes">the number of bytes to skip (positive forward, negative backwards).</param>
	/// <returns>the number of bytes actually skipped.</returns>
	/// <remarks>Throws <c>java.lang.IllegalArgumentException</c> if numberOfBytes is an invalid value.</remarks>
	long Skip(long numberOfBytes);

	/// <summary>Reset the cipher and then skip forward to a given position.</summary>
	/// <param name="position">the number of bytes in to set the cipher state to.</param>
	/// <returns>the byte position moved to.</returns>
	long SeekTo(long position);

	/// <summary>Return the current "position" of the cipher</summary>
	/// <value>the current byte position.</value>
	long Position { get; }
}
