namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using SymmetricKeyEncSessionPacket = Org.BouncyCastle.Bcpg.SymmetricKeyEncSessionPacket;

/*
 * A factory for performing PBE decryption operations.
 * The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
 * implementation to use for symmetric decryption of SKESK (symmetric-key-encrypted session-key) packets.
 */
public abstract partial class PbeDataDecryptorFactory : IPgpDataDecryptorFactory {
	private char[] passPhrase;

	private IPgpDigestCalculatorProvider calculatorProvider;

	private IPgps2kCalculator s2kCalculator;

	/*
	 * Construct a PBE data decryptor factory.
	 *
	 * @param passPhrase the pass phrase to generate decryption keys with.
	 * @param calculatorProvider the digest to use in key generation.
	 */
	protected PbeDataDecryptorFactory(char[] passPhrase, IPgpDigestCalculatorProvider calculatorProvider) : this(passPhrase, calculatorProvider, null) {
	}

	/*
	 * Construct a PBE data decryptor factory.
	 *
	 * @param passPhrase the pass phrase to generate decryption keys with.
	 * @param calculatorProvider the digest to use in hash-based key generation.
	 * @param s2kCalculator the calculator to use for memory-hard (Argon2) S2K key generation; may be
	 *                      null if Argon2 S2K specifiers are not expected.
	 */
	protected PbeDataDecryptorFactory(char[] passPhrase, IPgpDigestCalculatorProvider calculatorProvider, IPgps2kCalculator s2kCalculator) {
		this.passPhrase = passPhrase;
		this.calculatorProvider = calculatorProvider;
		this.s2kCalculator = s2kCalculator;
	}

	/*
	 * Generates an encryption key using the pass phrase and digest calculator configured for this
	 * factory.
	 *
	 * @param keyAlgorithm the {@link SymmetricKeyAlgorithmTags encryption algorithm} to generate a
	 *            key for.
	 * @param s2k the string-to-key specification to use to generate the key.
	 * @return the key bytes for the encryption algorithm, generated using the pass phrase of this
	 *         factory.
	 * @throws PGPException if an error occurs generating the key.
	 */
	public virtual byte[] MakeKeyFromPassPhrase(int keyAlgorithm, S2k s2k) {
		if (s2k.Type == S2k.Argon2) {
			return PgpUtilities.MakeKeyFromPassPhrase(s2kCalculator, keyAlgorithm, s2k, passPhrase);
		}
		return PgpUtilities.MakeKeyFromPassPhrase(new PgpUtilities.HashBasedS2kCalculator(calculatorProvider.Get(((int)s2k.HashAlgorithm))), keyAlgorithm, s2k, passPhrase);
	}

	/*
	 * Decrypts session data from a {@link SymmetricKeyEncSessionPacket#VERSION_4 v4 SKESK} packet.
	 * These are used in OpenPGP v4.
	 *
	 * @param keyAlgorithm the {@link SymmetricKeyAlgorithmTags encryption algorithm} used to
	 *            encrypt the session data.
	 * @param key the key bytes for the encryption algorithm.
	 * @param seckKeyData the encrypted session data to decrypt.
	 * @return the decrypted session data.
	 * @throws PGPException if an error occurs decrypting the session data.
	 */
	public abstract byte[] RecoverSessionData(int keyAlgorithm, byte[] key, byte[] seckKeyData);

	/*
	 * Recover the session data of a {@link SymmetricKeyEncSessionPacket#VERSION_5 v5 SKESK} or
	 * {@link SymmetricKeyEncSessionPacket#VERSION_6 v6 SKESK} packet.
	 * These are used in OpenPGP v5 and v6.
	 *
	 * @param keyData v5 or v6 SKESK packet
	 * @param ikm initial keying material (e.g. S2K result)
	 * @return session key
	 * @throws PGPException
	 */
	public abstract byte[] RecoverAEADEncryptedSessionData(SymmetricKeyEncSessionPacket keyData, byte[] ikm);

	public abstract IPgpDataDecryptor CreateDataDecryptor(bool a0, int a1, byte[] a2);

	public abstract IPgpDataDecryptor CreateDataDecryptor(AeadEncDataPacket a0, PgpSessionKey a1);

	public abstract IPgpDataDecryptor CreateDataDecryptor(SymmetricEncIntegrityPacket a0, PgpSessionKey a1);
}
