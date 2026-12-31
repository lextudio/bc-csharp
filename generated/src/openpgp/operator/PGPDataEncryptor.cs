namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>A data encryptor, combining a cipher instance and an optional integrity check calculator.</summary>
/// <remarks>
/// <see cref="IPgpDataEncryptor"/> instances are generally not constructed directly, but obtained from a
/// <see cref="IPgpDataEncryptorBuilder"/>.
/// </remarks>
public partial interface IPgpDataEncryptor {
	/// <summary>
	/// Constructs an encrypting output stream that encrypts data using the underlying cipher of this
	/// encryptor.
	/// </summary>
	/// <param name="out">the stream to wrap and write encrypted data to.</param>
	/// <returns>a cipher output stream appropriate to the type of this data encryptor.</returns>
	/// <remarks>
	/// The cipher instance in this encryptor is used for all output streams obtained from this
	/// method, so it should only be invoked once.
	/// </remarks>
	OutputStream GetOutputStream(OutputStream @out);

	/// <summary>Obtains the integrity check calculator configured for this encryptor instance.</summary>
	/// <value>
	/// the integrity check calculator, or <c>null</c> if no integrity checking was
	///         configured.
	/// </value>
	IPgpDigestCalculator IntegrityCalculator { get; }

	/// <summary>Gets the block size of the underlying cipher used by this encryptor.</summary>
	/// <value>the block size in bytes.</value>
	int BlockSize { get; }
}
