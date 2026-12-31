namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPublicKeyDataDecryptorFactory;
using ISessionKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.ISessionKeyDataDecryptorFactory;
using IntegrityProtectedInputStream = Org.BouncyCastle.Bcpg.OpenPgp.IntegrityProtectedInputStream;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using KeyPassphraseException = Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception.KeyPassphraseException;
using PbeDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.PbeDataDecryptorFactory;
using PgpEncryptedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedData;
using PgpEncryptedDataList = Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedDataList;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpObjectFactory = Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory;
using PgpPbeEncryptedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpPbeEncryptedData;
using PgpPublicKeyEncryptedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKeyEncryptedData;
using PgpSessionKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSessionKey;
using PgpSessionKeyEncryptedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpSessionKeyEncryptedData;
using PgpUtil = Org.BouncyCastle.Bcpg.OpenPgp.PgpUtil;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;

public partial class OpenPgpMessageProcessor {
	private readonly OpenPgpImplementation implementation;

	private readonly OpenPgpMessageProcessor.Configuration configuration;

	/// <summary>
	/// Create a new <see cref="OpenPgpMessageProcessor"/> using the default <see cref="OpenPgpImplementation"/>.
	/// </summary>
	public OpenPgpMessageProcessor() : this(OpenPgpImplementation.Instance) {
	}

	/// <summary>
	/// Create a new <see cref="OpenPgpMessageProcessor"/> using the given <see cref="OpenPgpImplementation"/>.
	/// </summary>
	/// <param name="implementation">openpgp implementation</param>
	public OpenPgpMessageProcessor(OpenPgpImplementation implementation) : this(implementation, implementation.Policy()) {
	}

	public OpenPgpMessageProcessor(OpenPgpImplementation implementation, IOpenPgpPolicy policy) {
		this.implementation = implementation;
		this.configuration = new OpenPgpMessageProcessor.Configuration(policy);
	}

	/// <summary>
	/// Add an <see cref="OpenPgpCertificate"/> for signature verification.
	/// If the message contains any signatures, the provided certificate will be considered as a candidate to verify
	/// the signature.
	/// </summary>
	/// <param name="issuerCertificate">OpenPGP certificate</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor AddVerificationCertificate(OpenPgpCertificate issuerCertificate) {
		configuration.certificatePool.AddItem(issuerCertificate);
		return this;
	}

	public virtual OpenPgpMessageProcessor VerifyNotAfter(Date date) {
		configuration.verifyNotAfter = date;
		return this;
	}

	public virtual OpenPgpMessageProcessor VerifyNotBefore(Date date) {
		configuration.verifyNotBefore = date;
		return this;
	}

	/// <summary>
	/// Add an <see cref="OpenPgpKey"/> as potential decryption key.
	/// If the message is encrypted for an <see cref="OpenPgpKey"/>, this key can be tried to decrypt the message.
	/// Keys added via this method will also be available for message decryption if the message was encrypted
	/// to an anonymous recipient (wildcard key-id / fingerprint).
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor AddDecryptionKey(OpenPgpKey key) {
		configuration.keyPool.AddItem(key);
		return this;
	}

	/// <summary>
	/// Add an <see cref="OpenPgpKey"/> as potential decryption key, along with a <see cref="IKeyPassphraseProvider"/> dedicated
	/// to this key.
	/// If the message is encrypted for an <see cref="OpenPgpKey"/>, this key can be tried to decrypt the message.
	/// Keys added via this method will also be available for message decryption if the message was encrypted
	/// to an anonymous recipient (wildcard key-id / fingerprint).
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor AddDecryptionKey(OpenPgpKey key, char[] passphrase) {
		configuration.keyPool.AddItem(key);
		configuration.keyPassphraseProvider.AddPassphrase(key, passphrase);
		return this;
	}

	/// <summary>
	/// Add a passphrase for secret key decryption.
	/// If the corresponding <see cref="OpenPgpKey"/> which key this passphrase for is known in advance,
	/// it is highly advised to call <see cref="OpenPgpMessageProcessor.AddDecryptionKey"/> instead, due to performance reasons.
	/// </summary>
	/// <param name="passphrase">key-passphrase</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor AddDecryptionKeyPassphrase(char[] passphrase) {
		configuration.keyPassphraseProvider.AddPassphrase(passphrase);
		return this;
	}

	/// <summary>
	/// Add a <see cref="IPublicKeyDataDecryptorFactoryProvider"/> to add support for custom data decryption schemes.
	/// This method can be used to implement support for message decryption using hardware tokens and smart cards.
	/// </summary>
	/// <param name="provider">provider</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor AddPublicKeyDataDecryptorFactoryProvider(IPublicKeyDataDecryptorFactoryProvider provider) {
		configuration.decryptorFactoryProviders.Add(provider);
		return this;
	}

	/// <summary>
	/// Set a provider for dynamically requesting missing passphrases used to unlock encrypted
	/// <see cref="OpenPgpKey">OpenPGPKeys</see>.
	/// This provider is called, if a key cannot be unlocked using any passphrase provided via
	/// <see cref="OpenPgpMessageProcessor.AddDecryptionKey"/>.
	/// </summary>
	/// <param name="keyPassphraseProvider">key passphrase provider</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor SetMissingOpenPGPKeyPassphraseProvider(IKeyPassphraseProvider keyPassphraseProvider) {
		this.configuration.keyPassphraseProvider.SetMissingPassphraseCallback(keyPassphraseProvider);
		return this;
	}

	/// <summary>
	/// Set a <see cref="IOpenPgpKeyMaterialProvider.IOpenPgpCertificateProvider"/> to allow dynamic requesting certificates
	/// for signature verification.
	/// This provider is called if the requested <see cref="OpenPgpCertificate"/> has not yet been added explicitly
	/// via <see cref="OpenPgpMessageProcessor.AddVerificationCertificate"/>.
	/// This allows lazily requesting verification certificates at runtime.
	/// </summary>
	/// <param name="certificateProvider">provider for OpenPGP certificates</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor SetMissingOpenPGPCertificateProvider(IOpenPgpKeyMaterialProvider.IOpenPgpCertificateProvider certificateProvider) {
		configuration.certificatePool.SetMissingItemCallback(certificateProvider);
		return this;
	}

	/// <summary>
	/// Set a provider for <see cref="OpenPgpKey">OpenPGPKeys</see>, which can be used to decrypt encrypted messages.
	/// This provider is called if an <see cref="OpenPgpKey"/> required to decrypt the message has not yet been
	/// explicitly added via <see cref="OpenPgpMessageProcessor.AddDecryptionKey"/>.
	/// This allows lazily requesting decryption keys at runtime.
	/// </summary>
	/// <param name="keyProvider">provider for OpenPGP keys</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor SetMissingOpenPGPKeyProvider(IOpenPgpKeyMaterialProvider.IOpenPgpKeyProvider keyProvider) {
		configuration.keyPool.SetMissingItemCallback(keyProvider);
		return this;
	}

	/// <summary>Set a passphrase to decrypt a symmetrically encrypted OpenPGP message.</summary>
	/// <param name="messagePassphrase">passphrase for message decryption</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor AddMessagePassphrase(char[] messagePassphrase) {
		this.configuration.AddMessagePassphrase(messagePassphrase);
		return this;
	}

	/// <summary>
	/// Set a <see cref="IMissingMessagePassphraseCallback"/> which will be invoked if the message is encrypted using a passphrase,
	/// but no working passphrase was provided.
	/// </summary>
	/// <param name="callback">callback</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor SetMissingMessagePassphraseCallback(IMissingMessagePassphraseCallback callback) {
		this.configuration.missingMessagePassphraseCallback = callback;
		return this;
	}

	/// <summary>
	/// Set a <see cref="PgpSessionKey"/> with which an encrypted OpenPGP message can be decrypted without the need for
	/// using a private key or passphrase.
	/// Typically, this method can be used, if the <see cref="PgpSessionKey"/> of a message is already known (e.g. because
	/// the message has already been decrypted before).
	/// The benefit of this is, that public-key operations can be costly.
	/// </summary>
	/// <param name="sessionKey">session key</param>
	/// <returns>this</returns>
	public virtual OpenPgpMessageProcessor SetSessionKey(PgpSessionKey sessionKey) {
		configuration.sessionKey = sessionKey;
		return this;
	}

	/// <summary>Process an OpenPGP message.</summary>
	/// <param name="messageIn">input stream of the OpenPGP message</param>
	/// <returns>plaintext input stream</returns>
	/// <exception cref="PgpException"></exception>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual OpenPgpMessageInputStream Process(InputStream messageIn) {
		// Remove potential ASCII armoring
		InputStream packetInputStream = PgpUtil.GetDecoderStream(messageIn);
		PgpObjectFactory objectFactory = implementation.PgpObjectFactory(packetInputStream);
		OpenPgpMessageInputStream @in = new OpenPgpMessageInputStream(objectFactory, this);
		@in.Process();
		return @in;
	}

	internal virtual Date GetVerifyNotBefore() {
		return configuration.verifyNotBefore;
	}

	internal virtual Date GetVerifyNotAfter() {
		return configuration.verifyNotAfter;
	}

	/// <summary>
	/// Bundle together metadata about the decryption result.
	/// That includes the encrypted data packet itself, the passphrase or (sub-)key that was used to decrypt the
	/// session-key, the session-key itself and lastly the resulting decrypted packet input stream.
	/// </summary>
	internal partial class Decrypted {
		internal readonly InputStream inputStream;

		internal readonly PgpSessionKey sessionKey;

		internal readonly PgpEncryptedData esk;

		internal OpenPgpCertificate.OpenPgpComponentKey decryptionKey;

		internal char[] decryptionPassphrase;

		public Decrypted(PgpEncryptedData encryptedData, PgpSessionKey decryptedSessionKey, InputStream decryptedIn) {
			this.esk = encryptedData;
			this.sessionKey = decryptedSessionKey;
			this.inputStream = decryptedIn;
		}
	}

	/// <summary>Decrypt an encrypted data packet by trying passphrases and/or decryption keys.</summary>
	/// <param name="encDataList">encrypted data</param>
	/// <returns>decrypted data</returns>
	/// <exception cref="PgpException">in case of an error</exception>
	internal virtual OpenPgpMessageProcessor.Decrypted Decrypt(PgpEncryptedDataList encDataList) {
		// Since decryption using session key is the most "deliberate" and "specific", we'll try that first
		if (configuration.sessionKey != null) {
			// decrypt with provided session key
			ISessionKeyDataDecryptorFactory decryptorFactory = implementation.SessionKeyDataDecryptorFactory(configuration.sessionKey);
			PgpSessionKeyEncryptedData encData = encDataList.ExtractSessionKeyEncryptedData();
			InputStream decryptedIn = encData.GetDataStream(decryptorFactory);
			IntegrityProtectedInputStream verifyingIn = new IntegrityProtectedInputStream(decryptedIn, encData);
			return new OpenPgpMessageProcessor.Decrypted(encData, configuration.sessionKey, verifyingIn);
		}
		List<object> skesks = Skesks(encDataList);
		List<object> pkesks = Pkesks(encDataList);
		List<object> anonPkesks = AnonPkesks(pkesks);
		PgpException exception = null;
		// If the user explicitly provided a message passphrase, we'll try that next
		if (!skesks.IsEmpty() && !configuration.messagePassphrases.IsEmpty()) {
			for (Iterator<object> itSkesk = skesks.Iterator(); itSkesk.HasNext(); ) {
				PgpPbeEncryptedData skesk = (PgpPbeEncryptedData)itSkesk.Next();
				for (Iterator<object> itPass = configuration.messagePassphrases.Iterator(); itPass.HasNext(); ) {
					char[] passphrase = (char[])itPass.Next();
					try {
						// Extract message session key with passphrase
						PbeDataDecryptorFactory passphraseDecryptorFactory = implementation.PbeDataDecryptorFactory(passphrase);
						PgpSessionKey decryptedSessionKey = skesk.GetSessionKey(passphraseDecryptorFactory);
						// Decrypt the message with the decrypted session key - the session key came from a passphrase, so a wrong one is reported by the SEIPD v1 quick check and the next passphrase/SKESK is tried
						ISessionKeyDataDecryptorFactory skDecryptorFactory = implementation.SessionKeyDataDecryptorFactory(decryptedSessionKey);
						PgpSessionKeyEncryptedData encData = encDataList.ExtractSessionKeyEncryptedData(true);
						InputStream decryptedIn = encData.GetDataStream(skDecryptorFactory);
						IntegrityProtectedInputStream verifyingIn = new IntegrityProtectedInputStream(decryptedIn, encData);
						OpenPgpMessageProcessor.Decrypted decrypted = new OpenPgpMessageProcessor.Decrypted(encData, decryptedSessionKey, verifyingIn);
						decrypted.decryptionPassphrase = passphrase;
						return decrypted;
					}
					catch (PgpException e) {
						OnException(e);
						// cache first exception, then continue to try next skesk if present
						exception = exception != null ? exception : e;
					}
				}
			}
		}
		// Then we'll try decryption using secret key(s)
		for (Iterator<object> itPkesk = pkesks.Iterator(); itPkesk.HasNext(); ) {
			PgpPublicKeyEncryptedData pkesk = (PgpPublicKeyEncryptedData)itPkesk.Next();
			KeyIdentifier identifier = pkesk.KeyIdentifier;
			OpenPgpKey key = configuration.keyPool.Provide(identifier);
			if (key == null) {
				continue;
			}
			OpenPgpKey.OpenPgpSecretKey decryptionKey = (OpenPgpKey.OpenPgpSecretKey)key.SecretKeys.Get(identifier);
			if (decryptionKey == null) {
				continue;
			}
			try {
				if (!decryptionKey.IsEncryptionKey()) {
					throw new PgpException("Key is not an encryption key and can therefore not decrypt.");
				}
				PgpSessionKey decryptedSessionKey = RecoverSessionKey(pkesk, decryptionKey);
				// Decrypt the message using the decrypted session key
				ISessionKeyDataDecryptorFactory skDecryptorFactory = implementation.SessionKeyDataDecryptorFactory(decryptedSessionKey);
				PgpSessionKeyEncryptedData encData = encDataList.ExtractSessionKeyEncryptedData();
				InputStream decryptedIn = encData.GetDataStream(skDecryptorFactory);
				IntegrityProtectedInputStream verifyingIn = new IntegrityProtectedInputStream(decryptedIn, encData);
				OpenPgpMessageProcessor.Decrypted decrypted = new OpenPgpMessageProcessor.Decrypted(encData, decryptedSessionKey, verifyingIn);
				decrypted.decryptionKey = decryptionKey;
				return decrypted;
			}
			catch (PgpException e) {
				OnException(e);
			}
		}
		// Edge-case: There are anonymous (wildcard) key identifiers
		if (!anonPkesks.IsEmpty()) {
			for (Iterator<object> itPkesk = anonPkesks.Iterator(); itPkesk.HasNext(); ) {
				PgpPublicKeyEncryptedData pkesk = (PgpPublicKeyEncryptedData)itPkesk.Next();
				Collection<OpenPgpKey> keys = configuration.keyPool.AllItems;
				for (Iterator<OpenPgpKey> itKey = keys.Iterator(); itKey.HasNext(); ) {
					OpenPgpKey key = (OpenPgpKey)itKey.Next();
					List<OpenPgpCertificate.OpenPgpComponentKey> encKeys = key.EncryptionKeys;
					for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> itEnc = encKeys.Iterator(); itEnc.HasNext(); ) {
						OpenPgpCertificate.OpenPgpComponentKey encryptionKey = (OpenPgpCertificate.OpenPgpComponentKey)itEnc.Next();
						OpenPgpKey.OpenPgpSecretKey decryptionKey = key.GetSecretKey(encryptionKey);
						if (decryptionKey == null) {
							// Missing (potentially stripped) secret key
							continue;
						}
						try {
							PgpSessionKey decryptedSessionKey = RecoverSessionKey(pkesk, decryptionKey);
							// Decrypt the message using the decrypted session key
							ISessionKeyDataDecryptorFactory skDecryptorFactory = implementation.SessionKeyDataDecryptorFactory(decryptedSessionKey);
							PgpSessionKeyEncryptedData encData = encDataList.ExtractSessionKeyEncryptedData();
							InputStream decryptedIn = encData.GetDataStream(skDecryptorFactory);
							IntegrityProtectedInputStream verifyingIn = new IntegrityProtectedInputStream(decryptedIn, encData);
							OpenPgpMessageProcessor.Decrypted decrypted = new OpenPgpMessageProcessor.Decrypted(encData, decryptedSessionKey, verifyingIn);
							decrypted.decryptionKey = decryptionKey;
							return decrypted;
						}
						catch (PgpException e) {
							OnException(e);
							// cache first exception, then continue to try next skesk if present
							exception = exception != null ? exception : e;
						}
					}
				}
			}
		}
		// And lastly, we'll prompt the user dynamically for a message passphrase
		if (!skesks.IsEmpty() && configuration.missingMessagePassphraseCallback != null) {
			char[] passphrase;
			while ((passphrase = configuration.missingMessagePassphraseCallback.MessagePassphrase) != null) {
				for (Iterator<object> itSkesk = skesks.Iterator(); itSkesk.HasNext(); ) {
					PgpPbeEncryptedData skesk = (PgpPbeEncryptedData)itSkesk.Next();
					try {
						// Decrypt the message session key using a passphrase
						PbeDataDecryptorFactory passphraseDecryptorFactory = implementation.PbeDataDecryptorFactory(passphrase);
						PgpSessionKey decryptedSessionKey = skesk.GetSessionKey(passphraseDecryptorFactory);
						// Decrypt the data using the decrypted session key - passphrase derived, so the SEIPD v1 quick check applies as above
						ISessionKeyDataDecryptorFactory skDecryptorFactory = implementation.SessionKeyDataDecryptorFactory(decryptedSessionKey);
						PgpSessionKeyEncryptedData encData = encDataList.ExtractSessionKeyEncryptedData(true);
						InputStream decryptedIn = encData.GetDataStream(skDecryptorFactory);
						IntegrityProtectedInputStream verifyingIn = new IntegrityProtectedInputStream(decryptedIn, encData);
						OpenPgpMessageProcessor.Decrypted decrypted = new OpenPgpMessageProcessor.Decrypted(encData, decryptedSessionKey, verifyingIn);
						decrypted.decryptionPassphrase = passphrase;
						return decrypted;
					}
					catch (PgpException e) {
						OnException(e);
						// cache first exception, then continue to try next skesk if present
						exception = exception != null ? exception : e;
					}
				}
			}
			if (exception != null) {
				throw exception;
			}
		}
		throw new PgpException("No working decryption method found.");
	}

	/// <summary>
	/// Return all symmetric-key-encrypted-session-key (SKESK) packets leading the encrypted data packet.
	/// </summary>
	/// <param name="encDataList">encrypted data list</param>
	/// <returns>list of skesk packets (might be empty)</returns>
	private List<object> Skesks(PgpEncryptedDataList encDataList) {
		List<object> list = new ArrayList<object>();
		for (Iterator<object> it = encDataList.Iterator(); it.HasNext(); ) {
			PgpEncryptedData encData = (PgpEncryptedData)it.Next();
			if (encData is PgpPbeEncryptedData) {
				list.Add(encData);
			}
		}
		return list;
	}

	/// <summary>
	/// Return all public-key-encrypted-session-key (PKESK) packets leading the encrypted data packet.
	/// </summary>
	/// <param name="encDataList">encrypted data list</param>
	/// <returns>list of pkesk packets (might be empty)</returns>
	private List<object> Pkesks(PgpEncryptedDataList encDataList) {
		List<object> list = new ArrayList<object>();
		for (Iterator<object> it = encDataList.Iterator(); it.HasNext(); ) {
			PgpEncryptedData encData = (PgpEncryptedData)it.Next();
			if (encData is PgpPublicKeyEncryptedData) {
				list.Add(encData);
			}
		}
		return list;
	}

	private List<object> AnonPkesks(List<object> pkesks) {
		List<object> list = new ArrayList<object>();
		for (Iterator<object> it = pkesks.Iterator(); it.HasNext(); ) {
			PgpPublicKeyEncryptedData pkesk = (PgpPublicKeyEncryptedData)it.Next();
			if (pkesk.KeyIdentifier.IsWildcard) {
				list.Add(pkesk);
			}
		}
		return list;
	}

	internal virtual OpenPgpCertificate ProvideCertificate(KeyIdentifier identifier) {
		return configuration.certificatePool.Provide(identifier);
	}

	internal virtual OpenPgpImplementation GetImplementation() {
		return implementation;
	}

	/// <summary>
	/// Return the <see cref="IOpenPgpPolicy"/> this processor was configured with. Note this is not
	/// necessarily <c>getImplementation().policy()</c> - the two-argument constructor takes a
	/// policy that overrides the implementation's own.
	/// </summary>
	/// <returns>the policy in force for this processor</returns>
	internal virtual IOpenPgpPolicy GetPolicy() {
		return configuration.policy;
	}

	/// <summary>
	/// Method that can be called if a <see cref="PgpException"/> is thrown.
	/// If the user provided a <see cref="OpenPgpMessageProcessor.IPgpExceptionCallback"/> (<c>Configuration.exceptionCallback</c> is not null),
	/// the exception will be passed along to that callback.
	/// Otherwise, nothing happens.
	/// </summary>
	/// <param name="e">exception</param>
	internal virtual void OnException(PgpException e) {
		if (configuration.exceptionCallback != null) {
			configuration.exceptionCallback.OnException(e);
		}
	}

	public virtual OpenPgpMessageProcessor SetExceptionCallback(OpenPgpMessageProcessor.IPgpExceptionCallback callback) {
		this.configuration.exceptionCallback = callback;
		return this;
	}

	/// <summary>Recover the session key of the given PKESK using the given secret key.</summary>
	/// <param name="pkesk">public-key encrypted session key packet</param>
	/// <param name="decryptionKey">secret key to decrypt with</param>
	/// <returns>the decrypted session key</returns>
	/// <exception cref="PgpException">if the session key cannot be recovered with this key</exception>
	/// <remarks>
	/// A key whose private key material is held externally (a smart card - see
	/// <see cref="SecretKeyPacket.UsageExternal"/>) cannot be unlocked into a
	/// <see cref="PgpKeyPair"/>, so for those the registered
	/// <see cref="IPublicKeyDataDecryptorFactoryProvider"/>s are consulted instead. This is shared by the
	/// key-identified and the anonymous (wildcard recipient) paths: both have to handle external keys, and
	/// a wildcard PKESK is exactly the case the external-secrets draft's best-effort lookup is for.
	/// </remarks>
	private PgpSessionKey RecoverSessionKey(PgpPublicKeyEncryptedData pkesk, OpenPgpKey.OpenPgpSecretKey decryptionKey) {
		if (decryptionKey.PGPSecretKey.IsExternalKey) {
			// Try custom PublicKeyDataDecryptorFactoryProviders (e.g. SmartCards). A provider that
			// cannot serve this key returns null, and one that fails outright must not stop the
			// remaining providers from being tried - so keep the first failure and report it only
			// if no provider succeeds.
			PgpException lastException = null;
			for (Iterator<IPublicKeyDataDecryptorFactoryProvider> itProv = configuration.decryptorFactoryProviders.Iterator(); itProv.HasNext(); ) {
				IPublicKeyDataDecryptorFactoryProvider provider = (IPublicKeyDataDecryptorFactoryProvider)itProv.Next();
				try {
					IPublicKeyDataDecryptorFactory pkDecryptorFactory = provider.ProvidePublicKeyDataDecryptorFactory(decryptionKey, configuration.keyPassphraseProvider);
					if (pkDecryptorFactory == null) {
						continue;
					}
					return pkesk.GetSessionKey(pkDecryptorFactory);
				}
				catch (PgpException e) {
					if (lastException == null) {
						lastException = e;
					}
				}
			}
			if (lastException != null) {
				throw lastException;
			}
			throw new PgpException("Cannot decrypt session key with external key.");
		}
		char[] keyPassphrase = configuration.keyPassphraseProvider.GetKeyPassword(decryptionKey);
		OpenPgpKey.OpenPgpPrivateKey privateKey = decryptionKey.Unlock(keyPassphrase);
		// unlock() answers null when there is no usable private key material rather than throwing
		PgpKeyPair unlockedKey = privateKey == null ? null : privateKey.KeyPair;
		if (unlockedKey == null) {
			throw new KeyPassphraseException(decryptionKey, new PgpException("Cannot unlock secret key."));
		}
		// Decrypt the message session key using the private key
		IPublicKeyDataDecryptorFactory pkDecryptorFactory_1 = implementation.PublicKeyDataDecryptorFactory(unlockedKey.PrivateKey);
		return pkesk.GetSessionKey(pkDecryptorFactory_1);
	}

	public partial class Configuration {
		internal readonly IOpenPgpPolicy policy;

		internal readonly OpenPgpKeyMaterialPool.OpenPgpCertificatePool certificatePool;

		internal readonly OpenPgpKeyMaterialPool.OpenPgpKeyPool keyPool;

		internal readonly IKeyPassphraseProvider.DefaultKeyPassphraseProvider keyPassphraseProvider;

		internal readonly List<IPublicKeyDataDecryptorFactoryProvider> decryptorFactoryProviders = new ArrayList<IPublicKeyDataDecryptorFactoryProvider>();

		public readonly List<object> messagePassphrases = new ArrayList<object>();

		internal IMissingMessagePassphraseCallback missingMessagePassphraseCallback;

		internal OpenPgpMessageProcessor.IPgpExceptionCallback exceptionCallback = null;

		internal PgpSessionKey sessionKey;

		internal Date verifyNotAfter = new Date();

		// now
		internal Date verifyNotBefore = new Date(0L);

		// beginning of time
		public Configuration(IOpenPgpPolicy policy) {
			this.policy = policy;
			this.certificatePool = new OpenPgpKeyMaterialPool.OpenPgpCertificatePool();
			this.keyPool = new OpenPgpKeyMaterialPool.OpenPgpKeyPool();
			this.keyPassphraseProvider = new IKeyPassphraseProvider.DefaultKeyPassphraseProvider();
		}

		/// <summary>
		/// Add a passphrase that will be tried when a symmetric-key-encrypted-session-key packet is found
		/// during the decryption process.
		/// </summary>
		/// <param name="messagePassphrase">passphrase to decrypt the message with</param>
		/// <returns>this</returns>
		public virtual OpenPgpMessageProcessor.Configuration AddMessagePassphrase(char[] messagePassphrase) {
			bool found = false;
			for (Iterator<object> it = messagePassphrases.Iterator(); it.HasNext(); ) {
				char[] existing = (char[])it.Next();
				found |= Arrays.AreEqual(existing, messagePassphrase);
			}
			if (!found) {
				messagePassphrases.Add(messagePassphrase);
			}
			return this;
		}
	}

	/// <summary>Callback to handle <see cref="PgpException">PGPExceptions</see>.</summary>
	public partial interface IPgpExceptionCallback {
		void OnException(PgpException e);
	}

	public sealed class IPgpExceptionCallbackLambda(System.Action<PgpException> body) : IPgpExceptionCallback {
		public void OnException(PgpException a0) {
			body(a0);
		}
	}
}
