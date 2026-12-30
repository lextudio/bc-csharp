namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using ArmoredOutputStream = Org.BouncyCastle.Bcpg.ArmoredOutputStream;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ICompressionAlgorithmTags = Org.BouncyCastle.Bcpg.ICompressionAlgorithmTags;
using IPgpDataEncryptorBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataEncryptorBuilder;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using InvalidEncryptionKeyException = Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception.InvalidEncryptionKeyException;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using PbeKeyEncryptionMethodGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PbeKeyEncryptionMethodGenerator;
using PgpCompressedDataGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpCompressedDataGenerator;
using PgpEncryptedDataGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedDataGenerator;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpLiteralData = Org.BouncyCastle.Bcpg.OpenPgp.PgpLiteralData;
using PgpLiteralDataGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpLiteralDataGenerator;
using PgpOnePassSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpOnePassSignature;
using PgpPadding = Org.BouncyCastle.Bcpg.OpenPgp.PgpPadding;
using PgpSignatureGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureGenerator;
using PreferredAeadCiphersuites = Org.BouncyCastle.Bcpg.Sig.PreferredAeadCiphersuites;
using PublicKeyKeyEncryptionMethodGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PublicKeyKeyEncryptionMethodGenerator;
using S2k = Org.BouncyCastle.Bcpg.S2k;

/*
 * Generator for OpenPGP messages.
 * This class can generate armored/unarmored, encrypted and/or signed OpenPGP message artifacts.
 * By default, the generator will merely pack plaintext into an armored
 * {@link org.bouncycastle.bcpg.LiteralDataPacket}.
 * If however, the user provides one or more recipient certificates/keys
 * ({@link #addEncryptionCertificate(OpenPGPCertificate)} /
 * {@link #addEncryptionCertificate(OpenPGPCertificate.OpenPGPComponentKey)})
 * or message passphrases {@link #addEncryptionPassphrase(char[])}, the message will be encrypted.
 * The encryption mechanism is automatically decided, based on the provided recipient certificates, aiming to maximize
 * interoperability.
 * If the user provides one or more signing keys by calling {@link #addSigningKey(OpenPGPKey)} or
 * {@link #addSigningKey(OpenPGPKey.OpenPGPSecretKey, KeyPassphraseProvider, SignatureParameters.Callback)},
 * the message will be signed.
 */
public partial class OpenPgpMessageGenerator : AbstractOpenPgpDocumentSignatureGenerator<OpenPgpMessageGenerator> {
	public const int BUFFER_SIZE = 1024;

	private bool isArmored = true;

	public bool isAllowPadding = true;

	private readonly List<OpenPgpCertificate.OpenPgpComponentKey> encryptionKeys = new ArrayList<OpenPgpCertificate.OpenPgpComponentKey>();

	private readonly List<KeyIdentifier> anonymousRecipients = new ArrayList<KeyIdentifier>();

	private readonly List<char[]> messagePassphrases = new ArrayList<char[]>();

	// Literal Data metadata
	private Date fileModificationDate = null;

	private string filename = null;

	private char format = PgpLiteralData.Binary;

	private PgpEncryptedDataGenerator.ISessionKeyExtractionCallback sessionKeyExtractionCallback;

	public OpenPgpMessageGenerator() : this(OpenPgpImplementation.GetInstance()) {
	}

	public OpenPgpMessageGenerator(OpenPgpImplementation implementation) : this(implementation, implementation.Policy()) {
	}

	public OpenPgpMessageGenerator(OpenPgpImplementation implementation, IOpenPgpPolicy policy) : base(implementation, policy) {
		Init_();
	}

	/*
	 * Add a recipients certificate to the set of encryption keys.
	 * Subkeys will be selected using the default {@link SubkeySelector}, which can be replaced by calling
	 * {@link #setEncryptionKeySelector(SubkeySelector)}.
	 * The recipient will be able to decrypt the message using their corresponding secret key.
	 *
	 * @param recipientCertificate recipient certificate (public key)
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator AddEncryptionCertificate(OpenPgpCertificate recipientCertificate) {
		return AddEncryptionCertificate(recipientCertificate, false);
	}

	/*
	 * Add a recipients certificate to the set of encryption keys.
	 * Subkeys will be selected using the default {@link SubkeySelector}, which can be replaced by calling
	 * {@link #setEncryptionKeySelector(SubkeySelector)}.
	 * The recipient will be able to decrypt the message using their corresponding secret key.
	 * If anonymousRecipient is true, the recipients key-identifier will be obfuscated via a wildcard key-identifier.
	 *
	 * @param recipientCertificate recipient certificate (public key)
	 * @param anonymousRecipient whether to obfuscate the recipients identity within the message
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator AddEncryptionCertificate(OpenPgpCertificate recipientCertificate, bool anonymousRecipient) {
		return AddEncryptionCertificate(recipientCertificate, encryptionKeySelector, anonymousRecipient);
	}

	/*
	 * Add a recipients certificate to the set of encryption keys.
	 * Subkeys will be selected using the provided {@link SubkeySelector}.
	 * The recipient will be able to decrypt the message using their corresponding secret key.
	 *
	 * @param recipientCertificate recipient certificate (public key)
	 * @param subkeySelector       selector for encryption subkeys
	 * @return this
	 * @throws InvalidEncryptionKeyException if the certificate is not capable of encryption
	 */
	public virtual OpenPgpMessageGenerator AddEncryptionCertificate(OpenPgpCertificate recipientCertificate, ISubkeySelector subkeySelector) {
		return AddEncryptionCertificate(recipientCertificate, subkeySelector, false);
	}

	/*
	 * Add a recipients certificate to the set of encryption keys.
	 * Subkeys will be selected using the provided {@link SubkeySelector}.
	 * The recipient will be able to decrypt the message using their corresponding secret key.
	 * If anonymous recipient is true, the identity of the recipient will be obfuscated via a wildcard key-identifier.
	 *
	 * @param recipientCertificate recipient certificate (public key)
	 * @param subkeySelector       selector for encryption subkeys
	 * @param anonymousRecipient   whether to obfuscate the recipients identity within the message
	 * @return this
	 * @throws InvalidEncryptionKeyException if the certificate is not capable of encryption
	 */
	public virtual OpenPgpMessageGenerator AddEncryptionCertificate(OpenPgpCertificate recipientCertificate, ISubkeySelector subkeySelector, bool anonymousRecipient) {
		List<OpenPgpCertificate.OpenPgpComponentKey> subkeys = subkeySelector.Select(recipientCertificate, policy);
		if (subkeys.IsEmpty()) {
			throw new InvalidEncryptionKeyException(recipientCertificate);
		}
		foreach (OpenPgpCertificate.OpenPgpComponentKey subkey in subkeys) {
			AddEncryptionCertificate(subkey, anonymousRecipient);
		}
		return this;
	}

	/*
	 * Add a (sub-)key to the set of recipient encryption keys.
	 * The recipient will be able to decrypt the message using their corresponding secret key.
	 *
	 * @param encryptionKey encryption capable subkey
	 * @return this
	 * @throws InvalidEncryptionKeyException if the key is not capable of encryption
	 */
	public virtual OpenPgpMessageGenerator AddEncryptionCertificate(OpenPgpCertificate.OpenPgpComponentKey encryptionKey) {
		return AddEncryptionCertificate(encryptionKey, false);
	}

	/*
	 * Add a (sub-)key to the set of recipient encryption keys.
	 * The recipient will be able to decrypt the message using their corresponding secret key.
	 * If anonymous recipient is true, the identity of the recipient will be obfuscated via a wildcard key-identifier.
	 *
	 * @param encryptionKey encryption capable subkey
	 * @param anonymousRecipient whether to obfuscate the recipients identity within the message
	 * @return this
	 * @throws InvalidEncryptionKeyException if the key is not capable of encryption
	 */
	public virtual OpenPgpMessageGenerator AddEncryptionCertificate(OpenPgpCertificate.OpenPgpComponentKey encryptionKey, bool anonymousRecipient) {
		if (!encryptionKey.IsEncryptionKey()) {
			throw new InvalidEncryptionKeyException(encryptionKey);
		}
		encryptionKeys.Add(encryptionKey);
		if (anonymousRecipient) {
			anonymousRecipients.Add(encryptionKey.GetKeyIdentifier());
		}
		return this;
	}

	/*
	 * Add a message passphrase.
	 * In addition to optional public key encryption, the message will be decryptable using the given passphrase.
	 *
	 * @param passphrase passphrase
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator AddEncryptionPassphrase(char[] passphrase) {
		messagePassphrases.Add(passphrase);
		return this;
	}

	/*
	 * Specify, whether the output OpenPGP message will be ASCII armored or not.
	 *
	 * @param armored boolean
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator SetArmored(bool armored) {
		this.isArmored = armored;
		return this;
	}

	public virtual OpenPgpMessageGenerator SetAllowPadding(bool allowPadding) {
		this.isAllowPadding = allowPadding;
		return this;
	}

	/*
	 * Set metadata (filename, modification date, binary format) from a file.
	 *
	 * @param file file
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator SetFileMetadata(File file) {
		this.filename = file.GetName();
		this.fileModificationDate = new Date(file.LastModified());
		this.format = PgpLiteralData.Binary;
		return this;
	}

	/*
	 * Set a callback which fires once the session key for message encryption is known.
	 * This callback can be used to extract the session key, e.g. to emit it to the user (in case of SOP).
	 *
	 * @param callback callback
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator SetSessionKeyExtractionCallback(PgpEncryptedDataGenerator.ISessionKeyExtractionCallback callback) {
		this.sessionKeyExtractionCallback = callback;
		return this;
	}

	/*
	 * Open an {@link OpenPGPMessageOutputStream} over the given output stream.
	 *
	 * @param out output stream
	 * @return OpenPGP message output stream
	 * @throws PGPException if the output stream cannot be created
	 */
	public virtual OpenPgpMessageOutputStream Open(OutputStream @out) {
		OpenPgpMessageOutputStream.Builder streamBuilder = OpenPgpMessageOutputStream.DoBuilder();
		ApplyOptionalAsciiArmor(streamBuilder);
		ApplyOptionalEncryption(streamBuilder, sessionKeyExtractionCallback);
		ApplySignatures(streamBuilder);
		ApplyOptionalCompression(streamBuilder);
		ApplyLiteralDataWrap(streamBuilder);
		return streamBuilder.Build(@out);
	}

	/*
	 * Apply ASCII armor if necessary.
	 * The output will only be wrapped in ASCII armor, if {@link #setArmored(boolean)} is set
	 * to true (is true by default).
	 * The {@link ArmoredOutputStream} will be instantiated using the {@link ArmoredOutputStreamFactory}
	 * which can be replaced using {@link #setArmorStreamFactory(ArmoredOutputStreamFactory)}.
	 *
	 * @param builder OpenPGP message output stream builder
	 */
	private void ApplyOptionalAsciiArmor(OpenPgpMessageOutputStream.Builder builder) {
		if (isArmored) {
			builder.Armor(armorStreamFactory);
		}
	}

	internal sealed class IOutputStreamFactory_1 : OpenPgpMessageOutputStream.IOutputStreamFactory {
		internal IOutputStreamFactory_1(OpenPgpMessageGenerator outer_, PgpEncryptedDataGenerator val_encGen) {
			this.outer_ = outer_;
			this.val_encGen = val_encGen;
		}

		public OutputStream Get(OutputStream o) {
			try {
				return Org.BouncyCastle.Sharpen.OutputStream.From(val_encGen.Open(o, new byte[BUFFER_SIZE]));
			}
			catch (System.IO.IOException e) {
				throw new PgpException("Could not open encryptor OutputStream", e);
			}
		}

		internal readonly PgpEncryptedDataGenerator val_encGen;

		internal readonly OpenPgpMessageGenerator outer_;
	}

	internal sealed class IOutputStreamFactory_2 : OpenPgpMessageOutputStream.IOutputStreamFactory {
		internal IOutputStreamFactory_2(OpenPgpMessageGenerator outer_) {
			this.outer_ = outer_;
		}

		internal sealed class IPaddingPacketFactory_3 : OpenPgpMessageOutputStream.IPaddingPacketFactory {
			internal IPaddingPacketFactory_3(IOutputStreamFactory_2 outer_) {
				this.outer_ = outer_;
			}

			public PgpPadding ProvidePaddingPacket() {
				return new PgpPadding();
			}

			internal readonly IOutputStreamFactory_2 outer_;
		}

		public OutputStream Get(OutputStream o) {
			return new OpenPgpMessageOutputStream.PaddingPacketAppenderOutputStream(o, new IPaddingPacketFactory_3(this));
		}

		internal readonly OpenPgpMessageGenerator outer_;
	}

	/*
	 * Optionally apply message encryption.
	 * If no recipient certificates and no encryption passphrases were supplied, no encryption
	 * will be applied.
	 * Otherwise, encryption mode and algorithms will be negotiated and message encryption will be applied.
	 *
	 * @param builder                      OpenPGP message output stream builder
	 * @param sessionKeyExtractionCallback callback to extract the session key (nullable)
	 */
	private void ApplyOptionalEncryption(OpenPgpMessageOutputStream.Builder builder, PgpEncryptedDataGenerator.ISessionKeyExtractionCallback sessionKeyExtractionCallback) {
		MessageEncryptionMechanism encryption = encryptionNegotiator.NegotiateEncryption(this);
		if (!encryption.IsEncrypted()) {
			return;
			// No encryption
		}
		IPgpDataEncryptorBuilder encBuilder = implementation.PgpDataEncryptorBuilder(encryption.GetSymmetricKeyAlgorithm());
		// Specify container type for the plaintext
		switch (encryption.GetMode().Ordinal()) {
		case 1 /* SEIPDv1 */:
			encBuilder.SetWithIntegrityPacket(true);
			break;
		case 2 /* SEIPDv2 */:
			encBuilder.SetWithAEAD(encryption.GetAeadAlgorithm(), 6);
			encBuilder.SetUseV6AEAD();
			break;
		case 3 /* LIBREPGP_OED */:
			encBuilder.SetWithAEAD(encryption.GetAeadAlgorithm(), 6);
			encBuilder.SetUseV5AEAD();
			break;
		}
		PgpEncryptedDataGenerator encGen = new PgpEncryptedDataGenerator(encBuilder);
		// For sake of interoperability and simplicity, we always use a dedicated session key for message encryption
		//  even if only a single PBE encryption method was added and S2K result could be used as session-key directly.
		encGen.SetForceSessionKey(true);
		encGen.SetSessionKeyExtractionCallback(sessionKeyExtractionCallback);
		// Setup asymmetric message encryption
		foreach (OpenPgpCertificate.OpenPgpComponentKey encryptionSubkey in encryptionKeys) {
			PublicKeyKeyEncryptionMethodGenerator method = implementation.PublicKeyKeyEncryptionMethodGenerator(encryptionSubkey.GetPGPPublicKey());
			// optionally mark recipient as anonymous
			method.SetUseWildcardRecipient(anonymousRecipients.Contains(encryptionSubkey.GetKeyIdentifier()));
			encGen.AddMethod(method);
		}
		// Setup symmetric (password-based) message encryption
		foreach (char[] passphrase in messagePassphrases) {
			PbeKeyEncryptionMethodGenerator skeskGen;
			switch (encryption.GetMode().Ordinal()) {
			case 1 /* SEIPDv1 */:
			case 3 /* LIBREPGP_OED */:
				// "v4" and LibrePGP use symmetric-key encrypted session key packets version 4 (SKESKv4)
				skeskGen = implementation.PbeKeyEncryptionMethodGenerator(passphrase);
				break;
			case 2 /* SEIPDv2 */:
				// v6 uses symmetric-key encrypted session key packets version 6 (SKESKv6) using AEAD
				skeskGen = implementation.PbeKeyEncryptionMethodGenerator(passphrase, S2k.Argon2Params.MemoryConstrainedParameters());
				break;
			default:
				continue;
			}
			skeskGen.SetSecureRandom(CryptoServicesRegistrar.GetSecureRandom());
			// Prevent NPE
			encGen.AddMethod(skeskGen);
		}
		// Finally apply encryption
		builder.Encrypt(new IOutputStreamFactory_1(this, encGen));
		// Optionally, append a padding packet as the last packet inside the SEIPDv2 packet.
		if (encryption.GetMode() == EncryptedDataPacketType.SEIPDv2 && isAllowPadding) {
			builder.Padding(new IOutputStreamFactory_2(this));
		}
	}

	internal sealed class IOutputStreamFactory_4 : OpenPgpMessageOutputStream.IOutputStreamFactory {
		internal IOutputStreamFactory_4(OpenPgpMessageGenerator outer_) {
			this.outer_ = outer_;
		}

		public OutputStream Get(OutputStream o) {
			outer_.AddSignToGenerator();
			// One-Pass-Signatures
			Iterator<PgpSignatureGenerator> sigGens = outer_.signatureGenerators.Iterator();
			while (sigGens.HasNext()) {
				PgpSignatureGenerator gen = sigGens.Next();
				PgpOnePassSignature ops = gen.GenerateOnePassVersion(sigGens.HasNext());
				ops.Encode(o);
			}
			return new OpenPgpMessageOutputStream.SignatureGeneratorOutputStream(o, outer_.signatureGenerators);
		}

		internal readonly OpenPgpMessageGenerator outer_;
	}

	/*
	 * Apply OpenPGP inline-signatures.
	 *
	 * @param builder OpenPGP message output stream builder
	 */
	private void ApplySignatures(OpenPgpMessageOutputStream.Builder builder) {
		builder.Sign(new IOutputStreamFactory_4(this));
	}

	internal sealed class IOutputStreamFactory_5 : OpenPgpMessageOutputStream.IOutputStreamFactory {
		internal IOutputStreamFactory_5(OpenPgpMessageGenerator outer_, PgpCompressedDataGenerator val_compGen) {
			this.outer_ = outer_;
			this.val_compGen = val_compGen;
		}

		public OutputStream Get(OutputStream o) {
			try {
				return Org.BouncyCastle.Sharpen.OutputStream.From(val_compGen.Open(o, new byte[BUFFER_SIZE]));
			}
			catch (System.IO.IOException e) {
				throw new PgpException("Could not apply compression", e);
			}
		}

		internal readonly PgpCompressedDataGenerator val_compGen;

		internal readonly OpenPgpMessageGenerator outer_;
	}

	private void ApplyOptionalCompression(OpenPgpMessageOutputStream.Builder builder) {
		int compressionAlgorithm = compressionNegotiator.NegotiateCompression(this, policy);
		if (compressionAlgorithm == ICompressionAlgorithmTags.UNCOMPRESSED) {
			return;
			// Uncompressed
		}
		PgpCompressedDataGenerator compGen = new PgpCompressedDataGenerator((global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag)(compressionAlgorithm));
		builder.Compress(new IOutputStreamFactory_5(this, compGen));
	}

	internal sealed class IOutputStreamFactory_6 : OpenPgpMessageOutputStream.IOutputStreamFactory {
		internal IOutputStreamFactory_6(OpenPgpMessageGenerator outer_, PgpLiteralDataGenerator val_litGen) {
			this.outer_ = outer_;
			this.val_litGen = val_litGen;
		}

		public OutputStream Get(OutputStream o) {
			try {
				return Org.BouncyCastle.Sharpen.OutputStream.From(val_litGen.Open(o, outer_.format, outer_.filename != null ? outer_.filename : "", Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(outer_.fileModificationDate != null ? outer_.fileModificationDate : PgpLiteralData.NowDate), new byte[BUFFER_SIZE]));
			}
			catch (System.IO.IOException e) {
				throw new PgpException("Could not apply literal data wrapping", e);
			}
		}

		internal readonly PgpLiteralDataGenerator val_litGen;

		internal readonly OpenPgpMessageGenerator outer_;
	}

	/*
	 * Setup wrapping of the message plaintext in a literal data packet.
	 *
	 * @param builder OpenPGP message output stream
	 */
	private void ApplyLiteralDataWrap(OpenPgpMessageOutputStream.Builder builder) {
		PgpLiteralDataGenerator litGen = new PgpLiteralDataGenerator();
		builder.LiteralData(new IOutputStreamFactory_6(this, litGen));
	}

	internal sealed class IArmoredOutputStreamFactory_7 : OpenPgpMessageGenerator.IArmoredOutputStreamFactory {
		internal IArmoredOutputStreamFactory_7(OpenPgpMessageGenerator outer_) {
			this.outer_ = outer_;
		}

		public ArmoredOutputStream Get(OutputStream outputStream) {
			return ArmoredOutputStream.DoBuilder().ClearHeaders().EnableCrc(false).Build(outputStream);
		}

		OutputStream OpenPgpMessageOutputStream.IOutputStreamFactory.Get(OutputStream a0) {
			return Get(a0);
		}

		internal readonly OpenPgpMessageGenerator outer_;
	}

	// Factory for creating ASCII armor
	private OpenPgpMessageGenerator.IArmoredOutputStreamFactory armorStreamFactory;

	internal sealed class ISubkeySelector_8 : ISubkeySelector {
		internal ISubkeySelector_8(OpenPgpMessageGenerator outer_) {
			this.outer_ = outer_;
		}

		public List<OpenPgpCertificate.OpenPgpComponentKey> Select(OpenPgpCertificate certificate, IOpenPgpPolicy policy) {
			List<OpenPgpCertificate.OpenPgpComponentKey> result = new ArrayList<OpenPgpCertificate.OpenPgpComponentKey>();
			for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> it = certificate.GetEncryptionKeys().Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpComponentKey key = it.Next();
				if (policy.IsAcceptablePublicKey(key.GetPGPPublicKey())) {
					result.Add(key);
				}
			}
			return result;
		}

		internal readonly OpenPgpMessageGenerator outer_;
	}

	private ISubkeySelector encryptionKeySelector;

	internal sealed class OpenPgpEncryptionNegotiator_9 : OpenPgpEncryptionNegotiator {
		internal OpenPgpEncryptionNegotiator_9(OpenPgpMessageGenerator outer_) {
			this.outer_ = outer_;
		}

		public override MessageEncryptionMechanism NegotiateEncryption(OpenPgpMessageGenerator configuration) {
			return MessageEncryptionMechanism.Aead(ISymmetricKeyAlgorithmTags.AES_256, IAeadAlgorithmTags.OCB);
		}

		internal readonly OpenPgpMessageGenerator outer_;
	}

	// Encryption method negotiator for when only password-based encryption is requested
	private OpenPgpEncryptionNegotiator passwordBasedEncryptionNegotiator;

	internal sealed class OpenPgpEncryptionNegotiator_10 : OpenPgpEncryptionNegotiator {
		internal OpenPgpEncryptionNegotiator_10(OpenPgpMessageGenerator outer_) {
			this.outer_ = outer_;
		}

		public override MessageEncryptionMechanism NegotiateEncryption(OpenPgpMessageGenerator configuration) {
			//            List<OpenPGPCertificate> certificates = encryptionKeys.stream()
			//                .map(OpenPGPCertificate.OpenPGPCertificateComponent::getCertificate)
			//                .distinct()
			//                .collect(Collectors.toList());
			List<OpenPgpCertificate> certificates = new ArrayList<OpenPgpCertificate>();
			Set<OpenPgpCertificate> uniqueCertificates = new HashSet<OpenPgpCertificate>();
			// For distinctness
			for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> it = outer_.encryptionKeys.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate cert = it.Next().GetCertificate();
				if (uniqueCertificates.Add(cert)) {
					// `Set.add()` returns true if the element was new
					certificates.Add(cert);
				}
			}
			// Decide, if SEIPDv2 (OpenPGP v6-style AEAD) is supported by all recipients.
			if (OpenPgpEncryptionNegotiator.AllRecipientsSupportSeipd2(certificates)) {
				PreferredAeadCiphersuites commonDenominator = OpenPgpEncryptionNegotiator.NegotiateAEADCiphersuite(certificates, outer_.policy);
				return MessageEncryptionMechanism.Aead(commonDenominator.GetAlgorithms()[0]);
			}
			else if (OpenPgpEncryptionNegotiator.AllRecipientsSupportLibrePGPOED(certificates)) {
				return MessageEncryptionMechanism.LibrePgp(OpenPgpEncryptionNegotiator.BestOEDEncryptionModeByWeight(certificates, outer_.policy));
			}
			else {
				return MessageEncryptionMechanism.IntegrityProtected(OpenPgpEncryptionNegotiator.BestSymmetricKeyAlgorithmByWeight(certificates, outer_.policy));
			}
		}

		internal readonly OpenPgpMessageGenerator outer_;
	}

	// Encryption method negotiator for when public-key encryption is requested
	private OpenPgpEncryptionNegotiator publicKeyBasedEncryptionNegotiator;

	internal sealed class OpenPgpEncryptionNegotiator_11 : OpenPgpEncryptionNegotiator {
		internal OpenPgpEncryptionNegotiator_11(OpenPgpMessageGenerator outer_) {
			this.outer_ = outer_;
		}

		public override MessageEncryptionMechanism NegotiateEncryption(OpenPgpMessageGenerator configuration) {
			// No encryption methods provided -> Unencrypted message
			if (outer_.encryptionKeys.IsEmpty() && outer_.messagePassphrases.IsEmpty()) {
				return MessageEncryptionMechanism.Unencrypted();
			}
			else if (outer_.encryptionKeys.IsEmpty()) {
				// delegate negotiation to pbe negotiator
				return outer_.passwordBasedEncryptionNegotiator.NegotiateEncryption(configuration);
			}
			else {
				// delegate negotiation to pkbe negotiator
				return outer_.publicKeyBasedEncryptionNegotiator.NegotiateEncryption(configuration);
			}
		}

		internal readonly OpenPgpMessageGenerator outer_;
	}

	// Primary encryption method negotiator
	private OpenPgpEncryptionNegotiator encryptionNegotiator;

	internal sealed class ICompressionNegotiator_12 : OpenPgpMessageGenerator.ICompressionNegotiator {
		internal ICompressionNegotiator_12(OpenPgpMessageGenerator outer_) {
			this.outer_ = outer_;
		}

		public int NegotiateCompression(OpenPgpMessageGenerator configuration, IOpenPgpPolicy policy) {
			return ICompressionAlgorithmTags.UNCOMPRESSED;
		}

		internal readonly OpenPgpMessageGenerator outer_;
	}

	// TODO: Implement properly, taking encryption into account (sign-only should not compress)
	private OpenPgpMessageGenerator.ICompressionNegotiator compressionNegotiator;

	/*
	 * Replace the default {@link OpenPGPEncryptionNegotiator} that gets to decide, which
	 * {@link MessageEncryptionMechanism} mode to use if only password-based encryption is used.
	 *
	 * @param pbeNegotiator custom PBE negotiator.
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator SetPasswordBasedEncryptionNegotiator(OpenPgpEncryptionNegotiator pbeNegotiator) {
		if (pbeNegotiator == null) {
			throw new System.ArgumentNullException();
		}
		this.passwordBasedEncryptionNegotiator = pbeNegotiator;
		return this;
	}

	/*
	 * Replace the default {@link OpenPGPEncryptionNegotiator} that decides, which
	 * {@link MessageEncryptionMechanism} mode to use if public-key encryption is used.
	 *
	 * @param pkbeNegotiator custom encryption negotiator that gets to decide if PK-based encryption is used
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator SetPublicKeyBasedEncryptionNegotiator(OpenPgpEncryptionNegotiator pkbeNegotiator) {
		if (pkbeNegotiator == null) {
			throw new System.ArgumentNullException();
		}
		this.publicKeyBasedEncryptionNegotiator = pkbeNegotiator;
		return this;
	}

	/*
	 * Replace the default encryption key selector with a custom implementation.
	 * The encryption key selector is responsible for selecting one or more encryption subkeys from a
	 * recipient certificate.
	 *
	 * @param encryptionKeySelector selector for encryption (sub-)keys
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator SetEncryptionKeySelector(ISubkeySelector encryptionKeySelector) {
		if (encryptionKeySelector == null) {
			throw new System.ArgumentNullException();
		}
		this.encryptionKeySelector = encryptionKeySelector;
		return this;
	}

	/*
	 * Replace the default {@link CompressionNegotiator} with a custom implementation.
	 * The {@link CompressionNegotiator} is used to negotiate, whether and how to compress the literal data packet.
	 *
	 * @param compressionNegotiator negotiator
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator SetCompressionNegotiator(OpenPgpMessageGenerator.ICompressionNegotiator compressionNegotiator) {
		if (compressionNegotiator == null) {
			throw new System.ArgumentNullException();
		}
		this.compressionNegotiator = compressionNegotiator;
		return this;
	}

	/*
	 * Replace the {@link ArmoredOutputStreamFactory} with a custom implementation.
	 *
	 * @param factory factory for {@link ArmoredOutputStream} instances
	 * @return this
	 */
	public virtual OpenPgpMessageGenerator SetArmorStreamFactory(OpenPgpMessageGenerator.IArmoredOutputStreamFactory factory) {
		if (factory == null) {
			throw new System.ArgumentNullException();
		}
		this.armorStreamFactory = factory;
		return this;
	}

	public partial interface IArmoredOutputStreamFactory : OpenPgpMessageOutputStream.IOutputStreamFactory {
		ArmoredOutputStream Get(OutputStream @out);

		OutputStream OpenPgpMessageOutputStream.IOutputStreamFactory.Get(OutputStream a0) {
			return Get(a0);
		}
	}

	public sealed class IArmoredOutputStreamFactoryLambda(System.Func<OutputStream, ArmoredOutputStream> body) : IArmoredOutputStreamFactory {
		public ArmoredOutputStream Get(OutputStream a0) {
			return body(a0);
		}
	}

	public partial interface ICompressionNegotiator {
		/*
		 * Negotiate a compression algorithm.
		 * Returning {@link org.bouncycastle.bcpg.CompressionAlgorithmTags#UNCOMPRESSED} will result in no compression.
		 *
		 * @param messageGenerator message generator
		 * @return negotiated compression algorithm ID
		 */
		int NegotiateCompression(OpenPgpMessageGenerator messageGenerator, IOpenPgpPolicy policy);
	}

	public sealed class ICompressionNegotiatorLambda(System.Func<OpenPgpMessageGenerator, IOpenPgpPolicy, int> body) : ICompressionNegotiator {
		public int NegotiateCompression(OpenPgpMessageGenerator a0, IOpenPgpPolicy a1) {
			return body(a0, a1);
		}
	}

	private void Init_() {
		armorStreamFactory = new IArmoredOutputStreamFactory_7(this);
		encryptionKeySelector = new ISubkeySelector_8(this);
		passwordBasedEncryptionNegotiator = new OpenPgpEncryptionNegotiator_9(this);
		publicKeyBasedEncryptionNegotiator = new OpenPgpEncryptionNegotiator_10(this);
		encryptionNegotiator = new OpenPgpEncryptionNegotiator_11(this);
		compressionNegotiator = new ICompressionNegotiator_12(this);
	}
}
