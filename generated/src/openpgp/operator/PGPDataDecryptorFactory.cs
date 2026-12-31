namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using SymmetricEncDataPacket = Org.BouncyCastle.Bcpg.SymmetricEncDataPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;

/// <summary>Base interface of factories for <see cref="IPgpDataDecryptor"/>.</summary>
public partial interface IPgpDataDecryptorFactory {
	/// <summary>
	/// Constructs a data decryptor for <see cref="SymmetricEncDataPacket">SED</see> or
	/// <see cref="SymmetricEncIntegrityPacket.Version1">v1 SEIPD</see> packets.
	/// </summary>
	/// <param name="withIntegrityPacket">
	/// <c>true</c> if the packet to be decrypted has integrity
	///            checking enabled.
	/// </param>
	/// <param name="encAlgorithm">
	/// the identifier of the <see cref="ISymmetricKeyAlgorithmTags">encryption algorithm</see> to decrypt with.
	/// </param>
	/// <param name="key">the bytes of the key for the cipher.</param>
	/// <returns>a data decryptor that can decrypt (and verify) streams of encrypted data.</returns>
	/// <exception cref="PgpException">
	/// if an error occurs initialising the decryption and integrity checking
	///             functions.
	/// </exception>
	IPgpDataDecryptor CreateDataDecryptor(bool withIntegrityPacket, int encAlgorithm, byte[] key);

	/// <summary>
	/// Constructs a data decryptor for <see cref="AeadEncDataPacket">AEAD Encrypted Data</see> packets.
	/// This method is used with OpenPGP v5 AEAD.
	/// </summary>
	/// <param name="aeadEncDataPacket">AEAD encrypted data packet</param>
	/// <param name="sessionKey">decrypted session key</param>
	/// <returns>a data decryptor that can decrypt (and verify) streams of encrypted data.</returns>
	/// <exception cref="PgpException">
	/// if an error occurs initialising the decryption and integrity checking
	///             functions.
	/// </exception>
	IPgpDataDecryptor CreateDataDecryptor(AeadEncDataPacket aeadEncDataPacket, PgpSessionKey sessionKey);

	/// <summary>
	/// Constructs a data decryptor for <see cref="SymmetricEncIntegrityPacket.Version2">v2 SEIPD</see> packets.
	/// This method is used with OpenPGP v6 AEAD.
	/// </summary>
	/// <param name="seipd">version 2 symmetrically encrypted integrity-protected data packet using AEAD.</param>
	/// <param name="sessionKey">decrypted session key</param>
	/// <returns>a data decryptor that can decrypt (and verify) streams of encrypted data.</returns>
	/// <exception cref="PgpException">
	/// if an error occurs initialising the decryption and integrity checking
	///             functions.
	/// </exception>
	IPgpDataDecryptor CreateDataDecryptor(SymmetricEncIntegrityPacket seipd, PgpSessionKey sessionKey);
}
