namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using IPbeSecretKeyEncryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyEncryptorFactory;
using IPgpDigestCalculatorProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculatorProvider;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using KeyFlags = Org.BouncyCastle.Bcpg.Sig.KeyFlags;
using PbeSecretKeyEncryptor = Org.BouncyCastle.Bcpg.OpenPgp.PbeSecretKeyEncryptor;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpKeyPairGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPairGenerator;
using PgpKeyPairGeneratorProvider = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPairGeneratorProvider;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSecretKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKey;
using PgpSecretKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyRing;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureGenerator;
using PgpSignatureSubpacketGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketGenerator;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using PublicSubkeyPacket = Org.BouncyCastle.Bcpg.PublicSubkeyPacket;
using S2k = Org.BouncyCastle.Bcpg.S2k;

/// <summary>High-level generator class for OpenPGP v6 keys.</summary>
public partial class OpenPgpKeyGenerator : AbstractOpenPgpKeySignatureGenerator<OpenPgpKeyGenerator> {
	// SECONDS
	private const long SECONDS_PER_MINUTE = 60;

	private const long SECONDS_PER_HOUR = 60 * SECONDS_PER_MINUTE;

	private const long SECONDS_PER_DAY = 24 * SECONDS_PER_HOUR;

	private const long SECONDS_PER_YEAR = 365 * SECONDS_PER_DAY;

	private readonly int keyVersion;

	private readonly OpenPgpImplementation implementationProvider;

	private readonly OpenPgpKeyGenerator.Configuration configuration;

	// contains BC or JCA/JCE implementations
	public OpenPgpKeyGenerator(OpenPgpImplementation implementation, bool aead, Date creationTime) : this(implementation, PublicKeyPacket.Version6, aead, creationTime) {
	}

	public OpenPgpKeyGenerator(OpenPgpImplementation implementationProvider, int version, bool aead, Date creationTime) : this(implementationProvider, version, implementationProvider.PgpKeyPairGeneratorProvider(), implementationProvider.PgpDigestCalculatorProvider(), implementationProvider.PbeSecretKeyEncryptorFactory(aead), implementationProvider.KeyFingerPrintCalculator(), creationTime) {
	}

	/// <summary>Generate a new OpenPGP key generator for v6 keys.</summary>
	/// <param name="kpGenProvider">key pair generator provider</param>
	/// <param name="digestCalculatorProvider">digest calculator provider</param>
	/// <param name="keyEncryptionBuilderProvider">secret key encryption builder provider (AEAD)</param>
	/// <param name="keyFingerPrintCalculator">calculator for key fingerprints</param>
	/// <param name="creationTime">key creation time</param>
	public OpenPgpKeyGenerator(OpenPgpImplementation implementationProvider, int keyVersion, PgpKeyPairGeneratorProvider kpGenProvider, IPgpDigestCalculatorProvider digestCalculatorProvider, IPbeSecretKeyEncryptorFactory keyEncryptionBuilderProvider, IKeyFingerPrintCalculator keyFingerPrintCalculator, Date creationTime) : base(implementationProvider, implementationProvider.Policy()) {
		if (keyVersion != PublicKeyPacket.Version4 && keyVersion != PublicKeyPacket.LibrePgp5 && keyVersion != PublicKeyPacket.Version6) {
			throw new System.ArgumentException("Generating keys of version " + keyVersion + " is not supported.");
		}
		this.implementationProvider = implementationProvider;
		this.keyVersion = keyVersion;
		this.configuration = new OpenPgpKeyGenerator.Configuration(creationTime, kpGenProvider, digestCalculatorProvider, keyEncryptionBuilderProvider, keyFingerPrintCalculator);
	}

	/// <summary>
	/// Generate an OpenPGP key consisting of a certify-only primary key,
	/// a dedicated signing-subkey and dedicated encryption-subkey.
	/// The key will optionally carry the provided user-id.
	/// See <see cref="PgpKeyPairGenerator.GeneratePrimaryKey"/> for the primary key type,
	/// <see cref="PgpKeyPairGenerator.GenerateSigningSubkey"/> for the signing-subkey type and
	/// <see cref="PgpKeyPairGenerator.GenerateEncryptionSubkey"/> for the encryption-subkey key type.
	/// </summary>
	/// <param name="userId">nullable user id</param>
	/// <returns>OpenPGP key</returns>
	/// <exception cref="PgpException">if the key cannot be prepared</exception>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey ClassicKey(string userId) {
		OpenPgpKeyGenerator.WithPrimaryKey builder = DoWithPrimaryKey().AddSigningSubkey().AddEncryptionSubkey();
		if (userId != null) {
			builder.AddUserId(userId);
		}
		return builder;
	}

	internal sealed class IKeyPairGeneratorCallback_1 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_1(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateX25519KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	internal sealed class IKeyPairGeneratorCallback_2 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_2(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateEd25519KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	internal sealed class IKeyPairGeneratorCallback_3 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_3(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateEd25519KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate an OpenPGP key consisting of an Ed25519 certify-only primary key,
	/// a dedicated Ed25519 sign-only subkey and dedicated X25519 encryption-only subkey.
	/// The key will optionally carry the provided user-id.
	/// </summary>
	/// <param name="userId">nullable user id</param>
	/// <returns>OpenPGP key</returns>
	/// <exception cref="PgpException">if the key cannot be generated</exception>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey Ed25519x25519Key(string userId) {
		OpenPgpKeyGenerator.WithPrimaryKey builder = DoWithPrimaryKey(new IKeyPairGeneratorCallback_3(this)).AddSigningSubkey(new IKeyPairGeneratorCallback_2(this)).AddEncryptionSubkey(new IKeyPairGeneratorCallback_1(this));
		if (userId != null) {
			builder.AddUserId(userId);
		}
		return builder;
	}

	internal sealed class IKeyPairGeneratorCallback_4 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_4(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateX448KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	internal sealed class IKeyPairGeneratorCallback_5 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_5(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateEd448KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	internal sealed class IKeyPairGeneratorCallback_6 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_6(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateEd448KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate an OpenPGP key consisting of an Ed448 certify-only primary key,
	/// a dedicated Ed448 sign-only subkey and dedicated X448 encryption-only subkey.
	/// The key will optionally carry the provided user-id.
	/// </summary>
	/// <param name="userId">nullable user id</param>
	/// <returns>OpenPGP key</returns>
	/// <exception cref="PgpException">if the key cannot be generated</exception>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey Ed448x448Key(string userId) {
		OpenPgpKeyGenerator.WithPrimaryKey builder = DoWithPrimaryKey(new IKeyPairGeneratorCallback_6(this)).AddSigningSubkey(new IKeyPairGeneratorCallback_5(this)).AddEncryptionSubkey(new IKeyPairGeneratorCallback_4(this));
		if (userId != null) {
			builder.AddUserId(userId);
		}
		return builder;
	}

	internal sealed class IKeyPairGeneratorCallback_7 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_7(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateMLDSA65Ed25519KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	internal sealed class IKeyPairGeneratorCallback_8 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_8(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateMLKEM768X25519KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate a post-quantum/traditional OpenPGP key as RFC 9980 specifies it: an ML-DSA-65 + Ed25519
	/// certify-only primary key, a dedicated ML-DSA-65 + Ed25519 sign-only subkey and a dedicated
	/// ML-KEM-768 + X25519 encryption-only subkey - the two algorithms a conformant implementation MUST support.
	/// The key will optionally carry the provided user-id. Only version 6 keys may use these algorithms.
	/// </summary>
	/// <param name="userId">nullable user id</param>
	/// <returns>OpenPGP key</returns>
	/// <exception cref="PgpException">if the key cannot be generated, in particular for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-2.1"/>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey MlDsa65Ed25519MlKem768X25519Key(string userId) {
		return PqcKey(userId, new IKeyPairGeneratorCallback_7(this), new IKeyPairGeneratorCallback_8(this));
	}

	internal sealed class IKeyPairGeneratorCallback_9 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_9(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateMLDSA87Ed448KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	internal sealed class IKeyPairGeneratorCallback_10 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_10(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateMLKEM1024X448KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate a post-quantum/traditional OpenPGP key at the higher RFC 9980 security level: an
	/// ML-DSA-87 + Ed448 certify-only primary key, a dedicated ML-DSA-87 + Ed448 sign-only subkey and a
	/// dedicated ML-KEM-1024 + X448 encryption-only subkey.
	/// The key will optionally carry the provided user-id. Only version 6 keys may use these algorithms.
	/// </summary>
	/// <param name="userId">nullable user id</param>
	/// <returns>OpenPGP key</returns>
	/// <exception cref="PgpException">if the key cannot be generated, in particular for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-2.1"/>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey MlDsa87Ed448MlKem1024X448Key(string userId) {
		return PqcKey(userId, new IKeyPairGeneratorCallback_9(this), new IKeyPairGeneratorCallback_10(this));
	}

	internal sealed class IKeyPairGeneratorCallback_11 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_11(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateSLHDSAShake128sKeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	internal sealed class IKeyPairGeneratorCallback_12 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_12(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateMLKEM768X25519KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate a post-quantum OpenPGP key with hash-based signatures: an SLH-DSA-SHAKE-128s certify-only
	/// primary key, a dedicated SLH-DSA-SHAKE-128s sign-only subkey and a dedicated ML-KEM-768 + X25519
	/// encryption-only subkey (the combination of RFC 9980 Appendix A.5). SLH-DSA signing is slow and its
	/// signatures are large; see RFC 9980 sec. 10.1 before choosing it.
	/// The key will optionally carry the provided user-id. Only version 6 keys may use these algorithms.
	/// </summary>
	/// <param name="userId">nullable user id</param>
	/// <returns>OpenPGP key</returns>
	/// <exception cref="PgpException">if the key cannot be generated, in particular for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-10.1"/>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey SlhDsaShake128sMlKem768X25519Key(string userId) {
		return PqcKey(userId, new IKeyPairGeneratorCallback_11(this), new IKeyPairGeneratorCallback_12(this));
	}

	internal sealed class IKeyPairGeneratorCallback_13 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_13(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateSLHDSAShake128fKeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	internal sealed class IKeyPairGeneratorCallback_14 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_14(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateMLKEM768X25519KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate a post-quantum OpenPGP key with fast hash-based signatures: an SLH-DSA-SHAKE-128f certify-only
	/// primary key, a dedicated SLH-DSA-SHAKE-128f sign-only subkey and a dedicated ML-KEM-768 + X25519
	/// encryption-only subkey (the combination of RFC 9980 Appendix A.6). The "f" parameter set signs faster
	/// than "s" at the price of a larger signature; see RFC 9980 sec. 10.1.
	/// The key will optionally carry the provided user-id. Only version 6 keys may use these algorithms.
	/// </summary>
	/// <param name="userId">nullable user id</param>
	/// <returns>OpenPGP key</returns>
	/// <exception cref="PgpException">if the key cannot be generated, in particular for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-10.1"/>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey SlhDsaShake128fMlKem768X25519Key(string userId) {
		return PqcKey(userId, new IKeyPairGeneratorCallback_13(this), new IKeyPairGeneratorCallback_14(this));
	}

	internal sealed class IKeyPairGeneratorCallback_15 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_15(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateSLHDSAShake256sKeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	internal sealed class IKeyPairGeneratorCallback_16 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_16(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateMLKEM1024X448KeyPair();
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate a post-quantum OpenPGP key with hash-based signatures at the higher security level: an
	/// SLH-DSA-SHAKE-256s certify-only primary key, a dedicated SLH-DSA-SHAKE-256s sign-only subkey and a
	/// dedicated ML-KEM-1024 + X448 encryption-only subkey (the combination of RFC 9980 Appendix A.7).
	/// The key will optionally carry the provided user-id. Only version 6 keys may use these algorithms.
	/// </summary>
	/// <param name="userId">nullable user id</param>
	/// <returns>OpenPGP key</returns>
	/// <exception cref="PgpException">if the key cannot be generated, in particular for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-10.1"/>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey SlhDsaShake256sMlKem1024X448Key(string userId) {
		return PqcKey(userId, new IKeyPairGeneratorCallback_15(this), new IKeyPairGeneratorCallback_16(this));
	}

	/// <summary>
	/// Build an RFC 9980 key: the signing algorithm for the certify-only primary key and the sign-only subkey,
	/// the KEM algorithm for the encryption-only subkey. RFC 9980 sec. 7.1 wants a certificate containing a
	/// PQ(/T) key to list AES-256 explicitly, which the default preferences of this generator already do.
	/// </summary>
	private OpenPgpKeyGenerator.WithPrimaryKey PqcKey(string userId, IKeyPairGeneratorCallback signingKey, IKeyPairGeneratorCallback encryptionKey) {
		OpenPgpKeyGenerator.WithPrimaryKey builder = DoWithPrimaryKey(signingKey).AddSigningSubkey(signingKey).AddEncryptionSubkey(encryptionKey);
		if (userId != null) {
			builder.AddUserId(userId);
		}
		return builder;
	}

	internal sealed class ISignatureSubpacketsFunction_17 : ISignatureSubpacketsFunction {
		internal ISignatureSubpacketsFunction_17(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets) {
			subpackets.SetKeyFlags(true, KeyFlags.CertifyOther | KeyFlags.SignData);
			return subpackets;
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate a sign-only OpenPGP key.
	/// The key consists of a single, user-id-less primary key, which is capable of signing and certifying.
	/// See <see cref="PgpKeyPairGenerator.GeneratePrimaryKey"/> for the key type.
	/// </summary>
	/// <returns>sign-only (+certify) OpenPGP key</returns>
	/// <exception cref="PgpException">if the key cannot be generated</exception>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey SignOnlyKey() {
		return DoWithPrimaryKey(IKeyPairGeneratorCallback.Util.PrimaryKey(), SignatureParameters.ICallback.Util.ModifyHashedSubpackets(new ISignatureSubpacketsFunction_17(this)));
	}

	internal sealed class IKeyPairGeneratorCallback_18 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_18(OpenPgpKeyGenerator outer_, int val_bitStrength) {
			this.outer_ = outer_;
			this.val_bitStrength = val_bitStrength;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateRsaKeyPair(val_bitStrength);
		}

		internal readonly int val_bitStrength;

		internal readonly OpenPgpKeyGenerator outer_;
	}

	internal sealed class ISignatureSubpacketsFunction_19 : ISignatureSubpacketsFunction {
		internal ISignatureSubpacketsFunction_19(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets) {
			subpackets.RemovePacketsOfType(ISignatureSubpacketTags.KeyFlags);
			subpackets.SetKeyFlags(KeyFlags.CertifyOther | KeyFlags.SignData | KeyFlags.EncryptStorage | KeyFlags.EncryptComms);
			return subpackets;
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate an OpenPGP key based on a single, multipurpose RSA key of the given strength.
	/// The key will carry a direct-key signature containing default preferences and flags.
	/// If the passed in userId is non-null, it will be added to the key.
	/// </summary>
	/// <param name="bitStrength">strength of the RSA key in bits (recommended values: 3072 and above).</param>
	/// <param name="userId">optional user-id</param>
	/// <returns>builder</returns>
	/// <exception cref="PgpException">if the key cannot be generated.</exception>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey SingletonRSAKey(int bitStrength, string userId) {
		OpenPgpKeyGenerator.WithPrimaryKey builder = DoWithPrimaryKey(new IKeyPairGeneratorCallback_18(this, bitStrength), SignatureParameters.ICallback.Util.ModifyHashedSubpackets(new ISignatureSubpacketsFunction_19(this)));
		if (userId != null) {
			builder.AddUserId(userId);
		}
		return builder;
	}

	internal sealed class IKeyPairGeneratorCallback_20 : IKeyPairGeneratorCallback {
		internal IKeyPairGeneratorCallback_20(OpenPgpKeyGenerator outer_, int val_bitStrength) {
			this.outer_ = outer_;
			this.val_bitStrength = val_bitStrength;
		}

		public PgpKeyPair GenerateFrom(PgpKeyPairGenerator generator) {
			return generator.GenerateRsaKeyPair(val_bitStrength);
		}

		internal readonly int val_bitStrength;

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate an OpenPGP key composed of 3 individual component keys based on RSA of the given strength in bits.
	/// The primary key will be used to certify third-party keys.
	/// A subkey is used for signing and a third subkey is used for encryption of messages both for storage and
	/// communications.
	/// The primary key will carry a direct-key signature containing default preferences and flags.
	/// The subkeys will be bound with subkey binding signatures.
	/// If the passed in userId is non-null, it will be added to the key.
	/// </summary>
	/// <param name="bitStrength">strength of the keys in bits (recommended values: 3072 and above)</param>
	/// <param name="userId">optional user-id</param>
	/// <returns>builder</returns>
	/// <exception cref="PgpException">if the key cannot be generated</exception>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey CompositeRSAKey(int bitStrength, string userId) {
		IKeyPairGeneratorCallback generatorCallback = new IKeyPairGeneratorCallback_20(this, bitStrength);
		OpenPgpKeyGenerator.WithPrimaryKey builder = DoWithPrimaryKey(generatorCallback).AddSigningSubkey(generatorCallback).AddEncryptionSubkey(generatorCallback);
		if (userId != null) {
			builder.AddUserId(userId);
		}
		return builder;
	}

	/// <summary>
	/// Generate an OpenPGP key with a certification-capable primary key.
	/// See <see cref="PgpKeyPairGenerator.GeneratePrimaryKey"/> for the primary key type
	/// </summary>
	/// <returns>builder</returns>
	/// <exception cref="PgpException">if the key cannot be generated</exception>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey DoWithPrimaryKey() {
		return DoWithPrimaryKey(IKeyPairGeneratorCallback.Util.PrimaryKey());
	}

	/// <summary>
	/// Generate an OpenPGP key with a certification-capable primary key.
	/// The primary key type can be decided using the <see cref="IKeyPairGeneratorCallback"/>.
	/// </summary>
	/// <param name="keyGenCallback">callback to decide the key type</param>
	/// <returns>builder</returns>
	/// <exception cref="PgpException">if the key cannot be generated</exception>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey DoWithPrimaryKey(IKeyPairGeneratorCallback keyGenCallback) {
		return DoWithPrimaryKey(keyGenCallback, null);
	}

	internal sealed class IHashedSubpacketsOperation_21 : Utils.IHashedSubpacketsOperation {
		internal IHashedSubpacketsOperation_21(OpenPgpKeyGenerator outer_) {
			this.outer_ = outer_;
		}

		public void Operate(PgpSignatureSubpacketGenerator hashedSubpackets) {
			hashedSubpackets = outer_.directKeySignatureSubpackets.Apply(hashedSubpackets);
			hashedSubpackets.SetKeyFlags(true, KeyFlags.CertifyOther);
			hashedSubpackets.SetKeyExpirationTime(false, 5 * SECONDS_PER_YEAR);
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>
	/// Generate an OpenPGP key with a certification-capable primary key.
	/// The primary key type can be decided using the <see cref="IKeyPairGeneratorCallback"/>.
	/// The <see cref="SignatureParameters.ICallback"/> can be used to modify the preferences in the direct-key self signature.
	/// If the callback itself is null, the generator will create a default direct-key signature.
	/// If the result of <see cref="SignatureParameters.ICallback.Apply"/> is null, no direct-key
	/// signature will be generated for the key.
	/// </summary>
	/// <param name="keyGenCallback">callback to decide the key type</param>
	/// <param name="preferenceSignatureCallback">callback to modify the direct-key signature</param>
	/// <returns>builder</returns>
	/// <exception cref="PgpException">if the key cannot be generated</exception>
	public virtual OpenPgpKeyGenerator.WithPrimaryKey DoWithPrimaryKey(IKeyPairGeneratorCallback keyGenCallback, SignatureParameters.ICallback preferenceSignatureCallback) {
		PgpKeyPair primaryKeyPair = keyGenCallback.GenerateFrom(configuration.kpGenProvider.Get(keyVersion, configuration.keyCreationTime));
		if (primaryKeyPair.PublicKey.PublicKeyPacket is PublicSubkeyPacket) {
			throw new System.ArgumentException("Primary key MUST NOT consist of subkey packet.");
		}
		if (!PublicKeyUtils.IsSigningAlgorithm(((int)primaryKeyPair.PublicKey.Algorithm))) {
			throw new PgpException("Primary key MUST use signing-capable algorithm.");
		}
		SignatureParameters parameters = Utils.ApplySignatureParameters(preferenceSignatureCallback, SignatureParameters.DirectKeySignature(implementationProvider.Policy()));
		if (parameters != null) {
			PgpSignatureGenerator preferenceSigGen = Utils.GetPgpSignatureGenerator(implementationProvider, primaryKeyPair.PublicKey, primaryKeyPair.PrivateKey, parameters, configuration.keyCreationTime, new IHashedSubpacketsOperation_21(this));
			primaryKeyPair = new PgpKeyPair(Utils.InjectCertification(primaryKeyPair.PublicKey, preferenceSigGen), primaryKeyPair.PrivateKey);
		}
		return new OpenPgpKeyGenerator.WithPrimaryKey(this, implementationProvider, configuration, primaryKeyPair);
	}

	/// <summary>
	/// Intermediate builder class.
	/// Constructs an OpenPGP key from a specified primary key.
	/// </summary>
	public partial class WithPrimaryKey {
		internal readonly OpenPgpImplementation implementation;

		internal readonly OpenPgpKeyGenerator.Configuration configuration;

		internal PgpKeyPair primaryKey;

		internal readonly List<PgpKeyPair> subkeys = new ArrayList<PgpKeyPair>();

		/// <summary>Builder.</summary>
		/// <param name="implementation">cryptographic implementation</param>
		/// <param name="primaryKey">specified primary key</param>
		internal WithPrimaryKey(OpenPgpKeyGenerator outer_, OpenPgpImplementation implementation, OpenPgpKeyGenerator.Configuration configuration, PgpKeyPair primaryKey) {
			this.outer_ = outer_;
			this.implementation = implementation;
			this.configuration = configuration;
			this.primaryKey = primaryKey;
		}

		/// <summary>Attach a User-ID with a positive certification to the key.</summary>
		/// <param name="userId">user-id</param>
		/// <returns>builder</returns>
		/// <exception cref="PgpException">if the user-id cannot be added</exception>
		public virtual OpenPgpKeyGenerator.WithPrimaryKey AddUserId(string userId) {
			return AddUserId(userId, null);
		}

		/// <summary>
		/// Attach a User-ID with a positive certification to the key.
		/// The subpackets of the user-id certification can be modified using the userIdSubpackets callback.
		/// </summary>
		/// <param name="userId">user-id</param>
		/// <param name="signatureParameters">signature parameters</param>
		/// <returns>builder</returns>
		/// <exception cref="PgpException">if the user-id cannot be added</exception>
		public virtual OpenPgpKeyGenerator.WithPrimaryKey AddUserId(string userId, SignatureParameters.ICallback signatureParameters) {
			// care - needs to run with Java 5.
			if (userId == null || userId.TrimAscii().Length == 0) {
				throw new System.ArgumentException("User-ID cannot be null or empty.");
			}
			SignatureParameters parameters = Utils.ApplySignatureParameters(signatureParameters, SignatureParameters.Certification(implementation.Policy()));
			if (parameters != null) {
				PgpSignatureGenerator uidSigGen = Utils.GetPgpSignatureGenerator(implementation, primaryKey.PublicKey, primaryKey.PrivateKey, parameters, configuration.keyCreationTime, null);
				primaryKey = new PgpKeyPair(Utils.InjectCertification(userId, primaryKey.PublicKey, uidSigGen), primaryKey.PrivateKey);
			}
			return this;
		}

		/// <summary>
		/// Add an encryption-capable subkey to the OpenPGP key.
		/// See <see cref="PgpKeyPairGenerator.GenerateEncryptionSubkey"/> for the key type.
		/// </summary>
		/// <returns>builder</returns>
		/// <exception cref="PgpException">if the key cannot be generated</exception>
		public virtual OpenPgpKeyGenerator.WithPrimaryKey AddEncryptionSubkey() {
			return AddEncryptionSubkey(IKeyPairGeneratorCallback.Util.EncryptionKey());
		}

		/// <summary>
		/// Add an encryption-capable subkey to the OpenPGP key.
		/// The type of the subkey can be decided by implementing the <see cref="IKeyPairGeneratorCallback"/>.
		/// </summary>
		/// <param name="keyGenCallback">callback to decide the encryption subkey type</param>
		/// <returns>builder</returns>
		/// <exception cref="PgpException">if the key cannot be generated</exception>
		public virtual OpenPgpKeyGenerator.WithPrimaryKey AddEncryptionSubkey(IKeyPairGeneratorCallback keyGenCallback) {
			return AddEncryptionSubkey(keyGenCallback, null);
		}

		/// <summary>
		/// Add an encryption-capable subkey to the OpenPGP key.
		/// The type of the subkey can be decided by implementing the <see cref="IKeyPairGeneratorCallback"/>.
		/// The binding signature can be modified by implementing the <see cref="ISignatureSubpacketsFunction"/>.
		/// </summary>
		/// <param name="generatorCallback">callback to specify the encryption key type.</param>
		/// <param name="bindingSubpacketsCallback">nullable callback to modify the binding signature subpackets</param>
		/// <returns>builder</returns>
		/// <exception cref="PgpException">if the key cannot be generated</exception>
		public virtual OpenPgpKeyGenerator.WithPrimaryKey AddEncryptionSubkey(IKeyPairGeneratorCallback generatorCallback, SignatureParameters.ICallback bindingSubpacketsCallback) {
			PgpKeyPairGenerator generator = configuration.kpGenProvider.Get(outer_.keyVersion, configuration.keyCreationTime);
			PgpKeyPair subkey = generatorCallback.GenerateFrom(generator);
			subkey = subkey.AsSubkey(implementation.KeyFingerPrintCalculator());
			return AddEncryptionSubkey(subkey, bindingSubpacketsCallback);
		}

		internal sealed class IHashedSubpacketsOperation_22 : Utils.IHashedSubpacketsOperation {
			internal IHashedSubpacketsOperation_22(OpenPgpKeyGenerator.WithPrimaryKey outer_) {
				this.outer_ = outer_;
			}

			public void Operate(PgpSignatureSubpacketGenerator hashedSubpackets) {
				hashedSubpackets = outer_.outer_.encryptionSubkeySubpackets.Apply(hashedSubpackets);
			}

			internal readonly OpenPgpKeyGenerator.WithPrimaryKey outer_;
		}

		/// <summary>
		/// Add an encryption-capable subkey to the OpenPGP key.
		/// IMPORTANT: The custom key encryptor will only be used, if in the final step the key is retrieved
		/// using <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/>.
		/// If instead <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/> is used, the key-specific encryptor is overwritten with an encryptor
		/// built from the argument passed into <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/>.
		/// </summary>
		/// <param name="encryptionSubkey">encryption subkey</param>
		/// <param name="bindingSubpacketsCallback">nullable callback to modify the subkey binding signature subpackets</param>
		/// <returns>builder</returns>
		/// <exception cref="PgpException">if the key cannot be generated</exception>
		public virtual OpenPgpKeyGenerator.WithPrimaryKey AddEncryptionSubkey(PgpKeyPair encryptionSubkey, SignatureParameters.ICallback bindingSubpacketsCallback) {
			if (!(encryptionSubkey.PublicKey.PublicKeyPacket is PublicSubkeyPacket)) {
				throw new System.ArgumentException("Encryption subkey MUST NOT consist of a primary key packet.");
			}
			if (!encryptionSubkey.PublicKey.IsEncryptionKey) {
				throw new PgpException("Encryption key MUST use encryption-capable algorithm.");
			}
			encryptionSubkey = UpdateSubkey(encryptionSubkey, bindingSubpacketsCallback, new IHashedSubpacketsOperation_22(this));
			subkeys.Add(encryptionSubkey);
			return this;
		}

		/// <summary>
		/// Add a signing-capable subkey to the OpenPGP key.
		/// The binding signature will contain a primary-key back-signature.
		/// See <see cref="PgpKeyPairGenerator.GenerateSigningSubkey"/> for the key type.
		/// </summary>
		/// <returns>builder</returns>
		/// <exception cref="PgpException">if the key cannot be generated</exception>
		public virtual OpenPgpKeyGenerator.WithPrimaryKey AddSigningSubkey() {
			return AddSigningSubkey(IKeyPairGeneratorCallback.Util.SigningKey());
		}

		/// <summary>
		/// Add a signing-capable subkey to the OpenPGP key.
		/// The signing-key type can be specified by overriding the <see cref="IKeyPairGeneratorCallback"/>.
		/// The binding signature will contain a primary-key back-signature.
		/// IMPORTANT: The custom subkey passphrase will only be used, if in the final step the key is retrieved
		/// using <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/>.
		/// If instead <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/> is used, the key-specific passphrase is overwritten with the argument
		/// passed into <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/>.
		/// </summary>
		/// <param name="keyGenCallback">callback to specify the signing-key type</param>
		/// <returns>builder</returns>
		/// <exception cref="PgpException">if the key cannot be generated</exception>
		public virtual OpenPgpKeyGenerator.WithPrimaryKey AddSigningSubkey(IKeyPairGeneratorCallback keyGenCallback) {
			return AddSigningSubkey(keyGenCallback, null, null);
		}

		/// <summary>
		/// Add a signing-capable subkey to the OpenPGP key.
		/// The signing-key type can be specified by overriding the <see cref="IKeyPairGeneratorCallback"/>.
		/// The binding signature will contain a primary-key back-signature.
		/// The contents of the binding signature(s) can be modified by overriding the respective
		/// <see cref="ISignatureSubpacketsFunction"/> instances.
		/// IMPORTANT: The custom subkey passphrase will only be used, if in the final step the key is retrieved
		/// using <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/>.
		/// If instead <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/> is used, the key-specific passphrase is overwritten with the argument
		/// passed into <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/>.
		/// </summary>
		/// <param name="keyGenCallback">callback to specify the signing-key type</param>
		/// <param name="bindingSignatureCallback">callback to modify the contents of the signing subkey binding signature</param>
		/// <param name="backSignatureCallback">callback to modify the contents of the embedded primary key binding signature</param>
		/// <returns>builder</returns>
		/// <exception cref="PgpException">if the key cannot be generated</exception>
		public virtual OpenPgpKeyGenerator.WithPrimaryKey AddSigningSubkey(IKeyPairGeneratorCallback keyGenCallback, SignatureParameters.ICallback bindingSignatureCallback, SignatureParameters.ICallback backSignatureCallback) {
			PgpKeyPair subkey = keyGenCallback.GenerateFrom(configuration.kpGenProvider.Get(outer_.keyVersion, configuration.keyCreationTime));
			subkey = subkey.AsSubkey(configuration.keyFingerprintCalculator);
			return AddSigningSubkey(subkey, bindingSignatureCallback, backSignatureCallback);
		}

		internal sealed class IHashedSubpacketsOperation_23 : Utils.IHashedSubpacketsOperation {
			internal IHashedSubpacketsOperation_23(OpenPgpKeyGenerator.WithPrimaryKey outer_, PgpSignature val_backSig) {
				this.outer_ = outer_;
				this.val_backSig = val_backSig;
			}

			public void Operate(PgpSignatureSubpacketGenerator hashedSubpackets) {
				hashedSubpackets = outer_.outer_.signingSubkeySubpackets.Apply(hashedSubpackets);
				Utils.AddEmbeddedSiganture(val_backSig, hashedSubpackets);
			}

			internal readonly PgpSignature val_backSig;

			internal readonly OpenPgpKeyGenerator.WithPrimaryKey outer_;
		}

		/// <summary>
		/// Add a signing-capable subkey to the OpenPGP key.
		/// The signing-key type can be specified by overriding the <see cref="IKeyPairGeneratorCallback"/>.
		/// The binding signature will contain a primary-key back-signature.
		/// The contents of the binding signature(s) can be modified by overriding the respective
		/// <see cref="ISignatureSubpacketsFunction"/> instances.
		/// IMPORTANT: The custom key encryptor will only be used, if in the final step the key is retrieved
		/// using <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/>.
		/// If instead <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/> is used, the key-specific encryptor is overwritten with an encryptor
		/// built from the argument passed into <see cref="OpenPgpKeyGenerator.WithPrimaryKey.Build"/>.
		/// </summary>
		/// <param name="signingSubkey">signing subkey</param>
		/// <param name="bindingSignatureCallback">callback to modify the contents of the signing subkey binding signature</param>
		/// <param name="backSignatureCallback">callback to modify the contents of the embedded primary key binding signature</param>
		/// <returns>builder</returns>
		/// <exception cref="PgpException">if the key cannot be generated</exception>
		public virtual OpenPgpKeyGenerator.WithPrimaryKey AddSigningSubkey(PgpKeyPair signingSubkey, SignatureParameters.ICallback bindingSignatureCallback, SignatureParameters.ICallback backSignatureCallback) {
			if (!(signingSubkey.PublicKey.PublicKeyPacket is PublicSubkeyPacket)) {
				throw new System.ArgumentException("Signing subkey MUST NOT consist of primary key packet.");
			}
			if (!PublicKeyUtils.IsSigningAlgorithm(((int)signingSubkey.PublicKey.Algorithm))) {
				throw new PgpException("Signing key MUST use signing-capable algorithm.");
			}
			SignatureParameters parameters = Utils.ApplySignatureParameters(backSignatureCallback, SignatureParameters.PrimaryKeyBinding(implementation.Policy()));
			// Generate PrimaryKeySignature (Back-Signature)
			PgpSignature backSig = Utils.GetBackSignature(signingSubkey, parameters, primaryKey.PublicKey, implementation, configuration.keyCreationTime);
			signingSubkey = UpdateSubkey(signingSubkey, bindingSignatureCallback, new IHashedSubpacketsOperation_23(this, backSig));
			subkeys.Add(signingSubkey);
			return this;
		}

		/// <summary>Build the <see cref="PgpSecretKeyRing">OpenPGP key</see> without protecting the secret keys.</summary>
		/// <returns>OpenPGP key</returns>
		/// <exception cref="PgpException">if the key cannot be generated</exception>
		public virtual OpenPgpKey Build() {
			return Build(null);
		}

		/// <summary>
		/// Build the <see cref="PgpSecretKeyRing">OpenPGP key</see> using a single passphrase used to protect all subkeys.
		/// The passphrase will override whichever key protectors were specified in previous builder steps.
		/// </summary>
		/// <param name="passphrase">nullable passphrase, zeroized before this method returns</param>
		/// <returns>OpenPGP key</returns>
		/// <exception cref="PgpException">if the key cannot be generated</exception>
		/// <remarks>
		/// The array passed in is zeroized once the key has been generated, so a caller that needs to keep
		/// the passphrase - to generate a second key with it, say - must pass a clone. This is the one place
		/// in the API that clears a caller's array; a <c>KeyPassphraseProvider</c> keeps ownership of what
		/// it hands out (see <see cref="IKeyPassphraseProvider.GetKeyPassword"/>).
		/// </remarks>
		public virtual OpenPgpKey Build(char[] passphrase) {
			PbeSecretKeyEncryptor primaryKeyEncryptor = configuration.keyEncryptorBuilderProvider.Build(passphrase, primaryKey.PublicKey.PublicKeyPacket);
			PgpSecretKey primarySecretKey = new PgpSecretKey(primaryKey.PrivateKey, primaryKey.PublicKey, configuration.digestCalculatorProvider.Get(IHashAlgorithmTags.Sha1), true, primaryKeyEncryptor);
			SanitizeKeyEncryptor(primaryKeyEncryptor);
			List<PgpSecretKey> keys = new ArrayList<PgpSecretKey>();
			keys.Add(primarySecretKey);
			for (Iterator<object> it = subkeys.Iterator(); it.HasNext(); ) {
				PgpKeyPair key = (PgpKeyPair)it.Next();
				PbeSecretKeyEncryptor subkeyEncryptor = configuration.keyEncryptorBuilderProvider.Build(passphrase, key.PublicKey.PublicKeyPacket);
				PgpSecretKey subkey = new PgpSecretKey(key.PrivateKey, key.PublicKey, configuration.digestCalculatorProvider.Get(IHashAlgorithmTags.Sha1), false, subkeyEncryptor);
				SanitizeKeyEncryptor(subkeyEncryptor);
				keys.Add(subkey);
			}
			if (passphrase != null) {
				Arrays.Fill(passphrase, unchecked((char)(0)));
			}
			PgpSecretKeyRing secretKeys = new PgpSecretKeyRing(keys);
			return new OpenPgpKey(secretKeys, implementation);
		}

		protected virtual void SanitizeKeyEncryptor(PbeSecretKeyEncryptor keyEncryptor) {
			if (keyEncryptor == null) {
				// Unprotected is okay
				return;
			}
			S2k s2k = keyEncryptor.S2K;
			if (s2k.Type == S2k.Simple || s2k.Type == S2k.Salted) {
				throw new System.ArgumentException("S2K specifiers SIMPLE and SALTED are not allowed for secret key encryption.");
			}
			else if (s2k.Type == S2k.Argon2) {
				if (keyEncryptor.AeadAlgorithm == 0) {
					throw new System.ArgumentException("Argon2 MUST be used with AEAD.");
				}
			}
		}

		internal PgpKeyPair UpdateSubkey(PgpKeyPair subkey, SignatureParameters.ICallback bindingSubpacketsCallback, Utils.IHashedSubpacketsOperation operation) {
			SignatureParameters parameters = Utils.ApplySignatureParameters(bindingSubpacketsCallback, SignatureParameters.SubkeyBinding(implementation.Policy()).SetSignatureCreationTime(configuration.keyCreationTime));
			if (parameters != null) {
				PgpSignatureGenerator bindingSigGen = Utils.GetPgpSignatureGenerator(implementation, primaryKey.PublicKey, primaryKey.PrivateKey, parameters, parameters.SignatureCreationTime, operation);
				PgpPublicKey publicSubkey = Utils.InjectCertification(subkey.PublicKey, bindingSigGen, primaryKey.PublicKey);
				subkey = new PgpKeyPair(publicSubkey, subkey.PrivateKey);
			}
			return subkey;
		}

		internal readonly OpenPgpKeyGenerator outer_;
	}

	/// <summary>Bundle implementation-specific provider classes.</summary>
	internal partial class Configuration {
		internal readonly Date keyCreationTime;

		internal readonly PgpKeyPairGeneratorProvider kpGenProvider;

		internal readonly IPgpDigestCalculatorProvider digestCalculatorProvider;

		internal readonly IPbeSecretKeyEncryptorFactory keyEncryptorBuilderProvider;

		internal readonly IKeyFingerPrintCalculator keyFingerprintCalculator;

		public Configuration(Date keyCreationTime, PgpKeyPairGeneratorProvider keyPairGeneratorProvider, IPgpDigestCalculatorProvider digestCalculatorProvider, IPbeSecretKeyEncryptorFactory keyEncryptorBuilderProvider, IKeyFingerPrintCalculator keyFingerPrintCalculator) {
			this.keyCreationTime = new Date((keyCreationTime.GetTime() / 1000) * 1000);
			this.kpGenProvider = keyPairGeneratorProvider;
			this.digestCalculatorProvider = digestCalculatorProvider;
			this.keyEncryptorBuilderProvider = keyEncryptorBuilderProvider;
			this.keyFingerprintCalculator = keyFingerPrintCalculator;
		}
	}
}
