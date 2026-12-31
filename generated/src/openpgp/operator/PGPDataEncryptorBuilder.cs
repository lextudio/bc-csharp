namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// A builder for <see cref="IPgpDataEncryptor"/> instances, which can be used to encrypt data objects.
/// </summary>
public partial interface IPgpDataEncryptorBuilder {
	/// <summary>The encryption algorithm used by data encryptors created by this builder.</summary>
	/// <value>one of the <see cref="ISymmetricKeyAlgorithmTags">symmetric encryption algorithms</see>.</value>
	int Algorithm { get; }

	int AeadAlgorithm { get; }

	int ChunkSize { get; }

	bool IsV5StyleAEAD { get; }

	/// <summary>Builds a data encryptor using the algorithm configured for this builder.</summary>
	/// <param name="keyBytes">the bytes of the key to use for the cipher.</param>
	/// <returns>a data encryptor with an initialised cipher.</returns>
	/// <exception cref="PgpException">if an error occurs initialising the configured encryption.</exception>
	IPgpDataEncryptor Build(byte[] keyBytes);

	/// <summary>
	/// Builds a data encryptor for OpenPGP v2 SEIPD (AEAD), deriving the message key and IV from
	/// the supplied session key and salt per RFC 9580 sec. 5.13.2, using this builder's crypto
	/// stack. Only meaningful when the builder is configured for v2 SEIPD (v6) AEAD; the derivation
	/// is owned here rather than by the caller so it runs through the same provider as the cipher.
	/// </summary>
	/// <param name="key">the session key.</param>
	/// <param name="salt">the 32-octet salt carried in the v2 SEIPD packet.</param>
	/// <returns>a data encryptor with an initialised AEAD cipher.</returns>
	/// <exception cref="PgpException">if an error occurs deriving the message key or initialising the cipher.</exception>
	IPgpDataEncryptor Build(byte[] key, byte[] salt);

	/// <summary>Gets the SecureRandom instance used by this builder.</summary>
	/// <remarks>
	/// If a SecureRandom has not been explicitly configured, a default <c>SecureRandom</c> is
	/// constructed and retained by the this builder.
	/// </remarks>
	SecureRandom SecureRandom { get; }

	/// <summary>
	/// Sets whether or not the resulting encrypted data will be protected using an integrity packet.
	/// </summary>
	/// <param name="withIntegrityPacket">true if an integrity packet is to be included, false otherwise.</param>
	/// <returns>the current builder.</returns>
	IPgpDataEncryptorBuilder SetWithIntegrityPacket(bool withIntegrityPacket);

	/// <summary>
	/// Sets whether the resulting encrypted data will be protected using an AEAD mode.
	///
	/// The chunkSize is used as a power of two, result in blocks (1 &lt;&lt; chunkSize) containing data
	/// with an extra 16 bytes for the tag. The minimum chunkSize is 6.
	/// </summary>
	/// <param name="aeadAlgorithm">the AEAD mode to use.</param>
	/// <param name="chunkSize">the size of the chunks to be processed with each nonce.</param>
	/// <returns>the current builder</returns>
	IPgpDataEncryptorBuilder SetWithAEAD(int aeadAlgorithm, int chunkSize);

	/// <summary>Specify we are using V5 AEAD.</summary>
	/// <returns>the current builder</returns>
	IPgpDataEncryptorBuilder SetUseV5AEAD();

	/// <summary>Specify we are using V6 AEAD.</summary>
	/// <returns>the current builder</returns>
	IPgpDataEncryptorBuilder SetUseV6AEAD();
}
