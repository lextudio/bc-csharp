namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using BcOpenPgpImplementation = Org.BouncyCastle.Bcpg.OpenPgp.Api.Bc.BcOpenPgpImplementation;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using IPbeSecretKeyDecryptorBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyDecryptorBuilderProvider;
using IPbeSecretKeyEncryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyEncryptorFactory;
using IPgpContentSignerBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentSignerBuilder;
using IPgpContentVerifierBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentVerifierBuilderProvider;
using IPgpDataEncryptorBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataEncryptorBuilder;
using IPgpDigestCalculatorProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculatorProvider;
using IPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPublicKeyDataDecryptorFactory;
using ISessionKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.ISessionKeyDataDecryptorFactory;
using PgpPrivateKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPrivateKey;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSessionKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSessionKey;
using S2k = Org.BouncyCastle.Bcpg.S2k;

/*
 * Bouncy Castle provides two implementations of OpenPGP operators.
 * The <pre>JCA/JCE</pre> implementation makes use of Java Cryptography Architecture and the
 * Java Cryptography Extension, while <pre>Bc</pre> uses Bouncy Castles Lightweight Cryptography API.
 * The purpose of {@link OpenPGPImplementation} is to define a shared interface for instantiating concrete
 * objects of either API.
 * It is advised to define the desired implementation by calling {@link #setInstance(OpenPGPImplementation)} and
 * acquiring it via {@link #getInstance()}, as swapping out the entire implementation can then be done by
 * replacing the instance in one single place.
 * This pattern was successfully explored by PGPainless.
 */
public abstract partial class OpenPgpImplementation {
	private static OpenPgpImplementation INSTANCE;

	private IOpenPgpPolicy policy = new OpenPgpDefaultPolicy();

	/*
	 * Replace the {@link OpenPGPImplementation} instance that is returned by {@link #getInstance()}.
	 * @param implementation instance
	 */
	public static void SetInstance(OpenPgpImplementation implementation) {
		INSTANCE = implementation;
	}

	/*
	 * Return the currently set {@link OpenPGPImplementation} instance.
	 * The default is {@link BcOpenPGPImplementation}.
	 *
	 * @return instance
	 */
	public static OpenPgpImplementation GetInstance() {
		if (INSTANCE == null) {
			SetInstance(new BcOpenPgpImplementation());
		}
		return INSTANCE;
	}

	public virtual IOpenPgpPolicy Policy() {
		return policy;
	}

	public virtual OpenPgpImplementation SetPolicy(IOpenPgpPolicy policy) {
		this.policy = policy;
		return this;
	}

	/*
	 * Return an instance of {@link PGPObjectFactory} based on the given {@link InputStream}.
	 *
	 * @param packetInputStream packet input stream
	 * @return object factory
	 */
	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory PgpObjectFactory(InputStream packetInputStream);

	/*
	 * Return an instance of {@link PGPContentVerifierBuilderProvider} which is responsible for providing
	 * implementations needed for signature verification.
	 *
	 * @return content verifier builder provider
	 */
	public abstract IPgpContentVerifierBuilderProvider PgpContentVerifierBuilderProvider();

	/*
	 * Return an instance of {@link PBESecretKeyDecryptorBuilderProvider} which is responsible for providing
	 * implementations needed for secret key unlocking.
	 *
	 * @return secret key decryptor builder provider
	 */
	public abstract IPbeSecretKeyDecryptorBuilderProvider PbeSecretKeyDecryptorBuilderProvider();

	/*
	 * Return an instance of {@link PGPDataEncryptorBuilder} which is responsible for providing implementations
	 * needed for creating encrypted data packets.
	 *
	 * @param symmetricKeyAlgorithm symmetric encryption algorithm
	 * @return data encryptor builder
	 */
	public abstract IPgpDataEncryptorBuilder PgpDataEncryptorBuilder(int symmetricKeyAlgorithm);

	/*
	 * Return an instance of {@link PublicKeyKeyEncryptionMethodGenerator} which is responsible for
	 * creating public-key-based encryptors for OpenPGP messages.
	 * Public-key-based encryptors are used when a message is encrypted for a recipients public key.
	 *
	 * @param encryptionSubkey subkey for which a message shall be encrypted
	 * @return public-key key-encryption method generator
	 */
	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PublicKeyKeyEncryptionMethodGenerator PublicKeyKeyEncryptionMethodGenerator(PgpPublicKey encryptionSubkey);

	/*
	 * Return an instance of {@link PBEKeyEncryptionMethodGenerator} which is responsible for creating
	 * symmetric-key-based encryptors for OpenPGP messages, using {@link S2K#SALTED_AND_ITERATED} mode.
	 * Symmetric-key-based encryptors are used when a message is encrypted using a passphrase.
	 *
	 * @param messagePassphrase passphrase to encrypt the message with
	 * @return pbe key encryption method generator
	 */
	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PbeKeyEncryptionMethodGenerator PbeKeyEncryptionMethodGenerator(char[] messagePassphrase);

	/*
	 * Return an instance of {@link PBEKeyEncryptionMethodGenerator} which is responsible for creating
	 * symmetric-key-based encryptors for OpenPGP messages, using {@link S2K#ARGON_2} mode.
	 * Symmetric-key-based encryptors are used when a message is encrypted using a passphrase.
	 *
	 * @param messagePassphrase passphrase to encrypt the message with
	 * @param argon2Params parameters for the Argon2 hash function
	 * @return pbe key encryption method generator
	 */
	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PbeKeyEncryptionMethodGenerator PbeKeyEncryptionMethodGenerator(char[] messagePassphrase, S2k.Argon2Params argon2Params);

	/*
	 * Return an instance of {@link PGPContentSignerBuilder}, which is responsible for providing concrete
	 * implementations needed for signature creation.
	 *
	 * @param publicKeyAlgorithm the signing-keys public-key algorithm
	 * @param hashAlgorithm signature hash algorithm
	 * @return content signer builder
	 */
	public abstract IPgpContentSignerBuilder PgpContentSignerBuilder(int publicKeyAlgorithm, int hashAlgorithm);

	/*
	 * Return an instance of the {@link PBEDataDecryptorFactory}, which is responsible for providing concrete
	 * implementations needed to decrypt OpenPGP messages that were encrypted symmetrically with a passphrase.
	 *
	 * @param messagePassphrase message passphrase
	 * @return pbe data decryptor factory
	 * @throws PGPException if the factory cannot be instantiated
	 */
	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PbeDataDecryptorFactory PbeDataDecryptorFactory(char[] messagePassphrase);

	/*
	 * Return an instance of the {@link SessionKeyDataDecryptorFactory}, which is responsible for providing
	 * concrete implementations needed to decrypt OpenPGP messages using a {@link PGPSessionKey}.
	 *
	 * @param sessionKey session key
	 * @return session-key data decryptor factory
	 */
	public abstract ISessionKeyDataDecryptorFactory SessionKeyDataDecryptorFactory(PgpSessionKey sessionKey);

	/*
	 * Return an instance of the {@link PublicKeyDataDecryptorFactory}, which is responsible for providing
	 * concrete implementations needed to decrypt OpenPGP messages using a {@link PGPPrivateKey}.
	 *
	 * @param decryptionKey private decryption key
	 * @return public-key data decryptor factory
	 */
	public abstract IPublicKeyDataDecryptorFactory PublicKeyDataDecryptorFactory(PgpPrivateKey decryptionKey);

	/*
	 * Return an instance of the {@link PGPDigestCalculatorProvider}, which is responsible for providing
	 * concrete {@link org.bouncycastle.openpgp.operator.PGPDigestCalculator} implementations.
	 *
	 * @return pgp digest calculator provider
	 * @throws PGPException if the provider cannot be instantiated
	 */
	public abstract IPgpDigestCalculatorProvider PgpDigestCalculatorProvider();

	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPairGeneratorProvider PgpKeyPairGeneratorProvider();

	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PgpContentSignerBuilderProvider PgpContentSignerBuilderProvider(int hashAlgorithmId);

	public abstract IKeyFingerPrintCalculator KeyFingerPrintCalculator();

	public abstract IPbeSecretKeyEncryptorFactory PbeSecretKeyEncryptorFactory(bool aead);

	public abstract IPbeSecretKeyEncryptorFactory PbeSecretKeyEncryptorFactory(bool aead, int symmetricKeyAlgorithm, int iterationCount);
}
