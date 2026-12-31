namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// A decryptor that wraps a stream of PGP encrypted data to decrypt, and optionally integrity check,
/// the data.
/// </summary>
public partial interface IPgpDataDecryptor {
	/// <summary>Wraps an encrypted data stream with a stream that will return the decrypted data.</summary>
	/// <param name="in">the encrypted data.</param>
	/// <returns>a decrypting stream.</returns>
	InputStream GetInputStream(InputStream @in);

	/// <summary>Obtains the block size of the encryption algorithm used in this decryptor.</summary>
	/// <value>the block size of the cipher in bytes.</value>
	int BlockSize { get; }

	/// <summary>Obtains the digest calculator used to verify the integrity check.</summary>
	IPgpDigestCalculator IntegrityCalculator { get; }
}
