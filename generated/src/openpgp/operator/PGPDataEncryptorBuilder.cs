namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * A builder for {@link PGPDataEncryptor} instances, which can be used to encrypt data objects.
 */
public partial interface IPgpDataEncryptorBuilder {
	/*
	 * The encryption algorithm used by data encryptors created by this builder.
	 *
	 * @return one of the {@link SymmetricKeyAlgorithmTags symmetric encryption algorithms}.
	 */
	int GetAlgorithm();

	int GetAeadAlgorithm();

	int GetChunkSize();

	bool IsV5StyleAEAD();

	/*
	 * Builds a data encryptor using the algorithm configured for this builder.
	 *
	 * @param keyBytes the bytes of the key to use for the cipher.
	 * @return a data encryptor with an initialised cipher.
	 * @throws PGPException if an error occurs initialising the configured encryption.
	 */
	IPgpDataEncryptor Build(byte[] keyBytes);

	/*
	 * Builds a data encryptor for OpenPGP v2 SEIPD (AEAD), deriving the message key and IV from
	 * the supplied session key and salt per RFC 9580 sec. 5.13.2, using this builder's crypto
	 * stack. Only meaningful when the builder is configured for v2 SEIPD (v6) AEAD; the derivation
	 * is owned here rather than by the caller so it runs through the same provider as the cipher.
	 *
	 * @param key  the session key.
	 * @param salt the 32-octet salt carried in the v2 SEIPD packet.
	 * @return a data encryptor with an initialised AEAD cipher.
	 * @throws PGPException if an error occurs deriving the message key or initialising the cipher.
	 */
	IPgpDataEncryptor Build(byte[] key, byte[] salt);

	/*
	 * Gets the SecureRandom instance used by this builder.
	 * <p>
	 * If a SecureRandom has not been explicitly configured, a default {@link SecureRandom} is
	 * constructed and retained by the this builder.</p>
	 */
	SecureRandom GetSecureRandom();

	/*
	 * Sets whether or not the resulting encrypted data will be protected using an integrity packet.
	 *
	 * @param withIntegrityPacket true if an integrity packet is to be included, false otherwise.
	 * @return the current builder.
	 */
	IPgpDataEncryptorBuilder SetWithIntegrityPacket(bool withIntegrityPacket);

	/*
	 * Sets whether the resulting encrypted data will be protected using an AEAD mode.
	 *
	 * The chunkSize is used as a power of two, result in blocks (1 &lt;&lt; chunkSize) containing data
	 * with an extra 16 bytes for the tag. The minimum chunkSize is 6.
	 *
	 * @param aeadAlgorithm the AEAD mode to use.
	 * @param chunkSize the size of the chunks to be processed with each nonce.
	 * @return the current builder
	 */
	IPgpDataEncryptorBuilder SetWithAEAD(int aeadAlgorithm, int chunkSize);

	/*
	 * Specify we are using V5 AEAD.
	 *
	 * @return the current builder
	 */
	IPgpDataEncryptorBuilder SetUseV5AEAD();

	/*
	 * Specify we are using V6 AEAD.
	 *
	 * @return the current builder
	 */
	IPgpDataEncryptorBuilder SetUseV6AEAD();
}
