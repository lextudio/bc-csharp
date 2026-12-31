namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using BcOpenPgpImplementation = Org.BouncyCastle.Bcpg.OpenPgp.Api.Bc.BcOpenPgpImplementation;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using IPbeSecretKeyDecryptorBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyDecryptorBuilderProvider;
using IPbeSecretKeyEncryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyEncryptorFactory;
using IPgpContentSignerBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentSignerBuilder;
using IPgpContentVerifierBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentVerifierBuilderProvider;
using IPgpDataEncryptorBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataEncryptorBuilder;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using IPgpDigestCalculatorProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculatorProvider;
using IPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPublicKeyDataDecryptorFactory;
using ISessionKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.ISessionKeyDataDecryptorFactory;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpPrivateKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPrivateKey;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSessionKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSessionKey;
using S2k = Org.BouncyCastle.Bcpg.S2k;

/// <summary>
/// Bouncy Castle provides two implementations of OpenPGP operators.
/// The
/// </summary>
/// <remarks>
/// <code>JCA/JCE</code> implementation makes use of Java Cryptography Architecture and the
/// Java Cryptography Extension, while <code>Bc</code> uses Bouncy Castles Lightweight Cryptography API.
/// The purpose of <see cref="OpenPgpImplementation"/> is to define a shared interface for instantiating concrete
/// objects of either API.
/// It is advised to define the desired implementation by calling <see cref="OpenPgpImplementation.Instance"/> and
/// acquiring it via <see cref="OpenPgpImplementation.Instance"/>, as swapping out the entire implementation can then be done by
/// replacing the instance in one single place.
/// This pattern was successfully explored by PGPainless.
/// </remarks>
public abstract partial class OpenPgpImplementation {
	private static OpenPgpImplementation INSTANCE;

	private IOpenPgpPolicy policy = new OpenPgpDefaultPolicy();

	/// <summary>
	/// Return the currently set <see cref="OpenPgpImplementation"/> instance.
	/// The default is <see cref="BcOpenPgpImplementation"/>.
	/// </summary>
	/// <value>instance</value>
	public static OpenPgpImplementation Instance {
		get {
			if (INSTANCE == null) {
				Instance = new BcOpenPgpImplementation();
			}
			return INSTANCE;
		}
		set {
			INSTANCE = value;
		}
	}

	public virtual IOpenPgpPolicy Policy() {
		return policy;
	}

	public virtual OpenPgpImplementation SetPolicy(IOpenPgpPolicy policy) {
		this.policy = policy;
		return this;
	}

	/// <summary>
	/// Return an instance of <see cref="global::Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory"/> based on the given <c>InputStream</c>.
	/// </summary>
	/// <param name="packetInputStream">packet input stream</param>
	/// <returns>object factory</returns>
	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory PgpObjectFactory(InputStream packetInputStream);

	/// <summary>
	/// Return an instance of <see cref="IPgpContentVerifierBuilderProvider"/> which is responsible for providing
	/// implementations needed for signature verification.
	/// </summary>
	/// <returns>content verifier builder provider</returns>
	public abstract IPgpContentVerifierBuilderProvider PgpContentVerifierBuilderProvider();

	/// <summary>
	/// Return an instance of <see cref="IPbeSecretKeyDecryptorBuilderProvider"/> which is responsible for providing
	/// implementations needed for secret key unlocking.
	/// </summary>
	/// <returns>secret key decryptor builder provider</returns>
	public abstract IPbeSecretKeyDecryptorBuilderProvider PbeSecretKeyDecryptorBuilderProvider();

	/// <summary>
	/// Return an instance of <see cref="IPgpDataEncryptorBuilder"/> which is responsible for providing implementations
	/// needed for creating encrypted data packets.
	/// </summary>
	/// <param name="symmetricKeyAlgorithm">symmetric encryption algorithm</param>
	/// <returns>data encryptor builder</returns>
	public abstract IPgpDataEncryptorBuilder PgpDataEncryptorBuilder(int symmetricKeyAlgorithm);

	/// <summary>
	/// Return an instance of <see cref="global::Org.BouncyCastle.Bcpg.OpenPgp.PublicKeyKeyEncryptionMethodGenerator"/> which is responsible for
	/// creating public-key-based encryptors for OpenPGP messages.
	/// Public-key-based encryptors are used when a message is encrypted for a recipients public key.
	/// </summary>
	/// <param name="encryptionSubkey">subkey for which a message shall be encrypted</param>
	/// <returns>public-key key-encryption method generator</returns>
	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PublicKeyKeyEncryptionMethodGenerator PublicKeyKeyEncryptionMethodGenerator(PgpPublicKey encryptionSubkey);

	/// <summary>
	/// Return an instance of <see cref="global::Org.BouncyCastle.Bcpg.OpenPgp.PbeKeyEncryptionMethodGenerator"/> which is responsible for creating
	/// symmetric-key-based encryptors for OpenPGP messages, using <see cref="S2k.SaltedAndIterated"/> mode.
	/// Symmetric-key-based encryptors are used when a message is encrypted using a passphrase.
	/// </summary>
	/// <param name="messagePassphrase">passphrase to encrypt the message with</param>
	/// <returns>pbe key encryption method generator</returns>
	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PbeKeyEncryptionMethodGenerator PbeKeyEncryptionMethodGenerator(char[] messagePassphrase);

	/// <summary>
	/// Return an instance of <see cref="global::Org.BouncyCastle.Bcpg.OpenPgp.PbeKeyEncryptionMethodGenerator"/> which is responsible for creating
	/// symmetric-key-based encryptors for OpenPGP messages, using <see cref="S2k.Argon2"/> mode.
	/// Symmetric-key-based encryptors are used when a message is encrypted using a passphrase.
	/// </summary>
	/// <param name="messagePassphrase">passphrase to encrypt the message with</param>
	/// <param name="argon2Params">parameters for the Argon2 hash function</param>
	/// <returns>pbe key encryption method generator</returns>
	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PbeKeyEncryptionMethodGenerator PbeKeyEncryptionMethodGenerator(char[] messagePassphrase, S2k.Argon2Params argon2Params);

	/// <summary>
	/// Return an instance of <see cref="IPgpContentSignerBuilder"/>, which is responsible for providing concrete
	/// implementations needed for signature creation.
	/// </summary>
	/// <param name="publicKeyAlgorithm">the signing-keys public-key algorithm</param>
	/// <param name="hashAlgorithm">signature hash algorithm</param>
	/// <returns>content signer builder</returns>
	public abstract IPgpContentSignerBuilder PgpContentSignerBuilder(int publicKeyAlgorithm, int hashAlgorithm);

	/// <summary>
	/// Return an instance of the <see cref="global::Org.BouncyCastle.Bcpg.OpenPgp.PbeDataDecryptorFactory"/>, which is responsible for providing concrete
	/// implementations needed to decrypt OpenPGP messages that were encrypted symmetrically with a passphrase.
	/// </summary>
	/// <param name="messagePassphrase">message passphrase</param>
	/// <returns>pbe data decryptor factory</returns>
	/// <exception cref="PgpException">if the factory cannot be instantiated</exception>
	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PbeDataDecryptorFactory PbeDataDecryptorFactory(char[] messagePassphrase);

	/// <summary>
	/// Return an instance of the <see cref="ISessionKeyDataDecryptorFactory"/>, which is responsible for providing
	/// concrete implementations needed to decrypt OpenPGP messages using a <see cref="PgpSessionKey"/>.
	/// </summary>
	/// <param name="sessionKey">session key</param>
	/// <returns>session-key data decryptor factory</returns>
	public abstract ISessionKeyDataDecryptorFactory SessionKeyDataDecryptorFactory(PgpSessionKey sessionKey);

	/// <summary>
	/// Return an instance of the <see cref="IPublicKeyDataDecryptorFactory"/>, which is responsible for providing
	/// concrete implementations needed to decrypt OpenPGP messages using a <see cref="PgpPrivateKey"/>.
	/// </summary>
	/// <param name="decryptionKey">private decryption key</param>
	/// <returns>public-key data decryptor factory</returns>
	public abstract IPublicKeyDataDecryptorFactory PublicKeyDataDecryptorFactory(PgpPrivateKey decryptionKey);

	/// <summary>
	/// Return an instance of the <see cref="IPgpDigestCalculatorProvider"/>, which is responsible for providing
	/// concrete <see cref="IPgpDigestCalculator"/> implementations.
	/// </summary>
	/// <returns>pgp digest calculator provider</returns>
	/// <exception cref="PgpException">if the provider cannot be instantiated</exception>
	public abstract IPgpDigestCalculatorProvider PgpDigestCalculatorProvider();

	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPairGeneratorProvider PgpKeyPairGeneratorProvider();

	public abstract global::Org.BouncyCastle.Bcpg.OpenPgp.PgpContentSignerBuilderProvider PgpContentSignerBuilderProvider(int hashAlgorithmId);

	public abstract IKeyFingerPrintCalculator KeyFingerPrintCalculator();

	public abstract IPbeSecretKeyEncryptorFactory PbeSecretKeyEncryptorFactory(bool aead);

	public abstract IPbeSecretKeyEncryptorFactory PbeSecretKeyEncryptorFactory(bool aead, int symmetricKeyAlgorithm, int iterationCount);
}
