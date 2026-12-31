namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using SymmetricKeyEncSessionPacket = Org.BouncyCastle.Bcpg.SymmetricKeyEncSessionPacket;

/// <summary>
/// A factory for performing PBE decryption operations.
/// The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
/// implementation to use for symmetric decryption of SKESK (symmetric-key-encrypted session-key) packets.
/// </summary>
public abstract partial class PbeDataDecryptorFactory : IPgpDataDecryptorFactory {
	private char[] passPhrase;

	private IPgpDigestCalculatorProvider calculatorProvider;

	private IPgps2kCalculator s2kCalculator;

	/// <summary>Construct a PBE data decryptor factory.</summary>
	/// <param name="passPhrase">the pass phrase to generate decryption keys with.</param>
	/// <param name="calculatorProvider">the digest to use in key generation.</param>
	protected PbeDataDecryptorFactory(char[] passPhrase, IPgpDigestCalculatorProvider calculatorProvider) : this(passPhrase, calculatorProvider, null) {
	}

	/// <summary>Construct a PBE data decryptor factory.</summary>
	/// <param name="passPhrase">the pass phrase to generate decryption keys with.</param>
	/// <param name="calculatorProvider">the digest to use in hash-based key generation.</param>
	/// <param name="s2kCalculator">
	/// the calculator to use for memory-hard (Argon2) S2K key generation; may be
	///                      null if Argon2 S2K specifiers are not expected.
	/// </param>
	protected PbeDataDecryptorFactory(char[] passPhrase, IPgpDigestCalculatorProvider calculatorProvider, IPgps2kCalculator s2kCalculator) {
		this.passPhrase = passPhrase;
		this.calculatorProvider = calculatorProvider;
		this.s2kCalculator = s2kCalculator;
	}

	/// <summary>
	/// Generates an encryption key using the pass phrase and digest calculator configured for this
	/// factory.
	/// </summary>
	/// <param name="keyAlgorithm">
	/// the <see cref="ISymmetricKeyAlgorithmTags">encryption algorithm</see> to generate a
	///            key for.
	/// </param>
	/// <param name="s2k">the string-to-key specification to use to generate the key.</param>
	/// <returns>
	/// the key bytes for the encryption algorithm, generated using the pass phrase of this
	///         factory.
	/// </returns>
	/// <exception cref="PgpException">if an error occurs generating the key.</exception>
	public virtual byte[] MakeKeyFromPassPhrase(int keyAlgorithm, S2k s2k) {
		if (s2k.Type == S2k.Argon2) {
			return PgpUtilities.MakeKeyFromPassPhrase(s2kCalculator, keyAlgorithm, s2k, passPhrase);
		}
		return PgpUtilities.MakeKeyFromPassPhrase(new PgpUtilities.HashBasedS2kCalculator(calculatorProvider.Get(((int)s2k.HashAlgorithm))), keyAlgorithm, s2k, passPhrase);
	}

	/// <summary>
	/// Decrypts session data from a <see cref="SymmetricKeyEncSessionPacket.Version4">v4 SKESK</see> packet.
	/// These are used in OpenPGP v4.
	/// </summary>
	/// <param name="keyAlgorithm">
	/// the <see cref="ISymmetricKeyAlgorithmTags">encryption algorithm</see> used to
	///            encrypt the session data.
	/// </param>
	/// <param name="key">the key bytes for the encryption algorithm.</param>
	/// <param name="seckKeyData">the encrypted session data to decrypt.</param>
	/// <returns>the decrypted session data.</returns>
	/// <exception cref="PgpException">if an error occurs decrypting the session data.</exception>
	public abstract byte[] RecoverSessionData(int keyAlgorithm, byte[] key, byte[] seckKeyData);

	/// <summary>
	/// Recover the session data of a <see cref="SymmetricKeyEncSessionPacket.Version5">v5 SKESK</see> or
	/// <see cref="SymmetricKeyEncSessionPacket.Version6">v6 SKESK</see> packet.
	/// These are used in OpenPGP v5 and v6.
	/// </summary>
	/// <param name="keyData">v5 or v6 SKESK packet</param>
	/// <param name="ikm">initial keying material (e.g. S2K result)</param>
	/// <returns>session key</returns>
	/// <exception cref="PgpException"></exception>
	public abstract byte[] RecoverAEADEncryptedSessionData(SymmetricKeyEncSessionPacket keyData, byte[] ikm);

	public abstract IPgpDataDecryptor CreateDataDecryptor(bool a0, int a1, byte[] a2);

	public abstract IPgpDataDecryptor CreateDataDecryptor(AeadEncDataPacket a0, PgpSessionKey a1);

	public abstract IPgpDataDecryptor CreateDataDecryptor(SymmetricEncIntegrityPacket a0, PgpSessionKey a1);
}
