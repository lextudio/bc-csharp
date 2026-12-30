namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPbeSecretKeyDecryptorBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyDecryptorBuilderProvider;
using IPbeSecretKeyEncryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyEncryptorFactory;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using KeyPassphraseException = Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception.KeyPassphraseException;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using PbeSecretKeyDecryptor = Org.BouncyCastle.Bcpg.OpenPgp.PbeSecretKeyDecryptor;
using PbeSecretKeyEncryptor = Org.BouncyCastle.Bcpg.OpenPgp.PbeSecretKeyEncryptor;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpKeyValidationException = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyValidationException;
using PgpPrivateKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPrivateKey;
using PgpSecretKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKey;
using PgpSecretKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyRing;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;

/*
 * An {@link OpenPGPKey} (TSK - transferable secret key) is the pendant to an {@link OpenPGPCertificate},
 * but containing the secret key material in addition to the public components.
 * It consists of one or multiple {@link OpenPGPSecretKey} objects.
 */
public partial class OpenPgpKey : OpenPgpCertificate {
	// This class extends OpenPGPCertificate, but also holds secret key components in a dedicated map.
	private readonly Map<KeyIdentifier, OpenPgpKey.OpenPgpSecretKey> secretKeys;

	/*
	 * Create an {@link OpenPGPKey} instance based on a {@link PGPSecretKeyRing}.
	 * The {@link OpenPGPImplementation} will be acquired by invoking {@link OpenPGPImplementation#getInstance()}.
	 *
	 * @param keyRing secret key ring
	 */
	public OpenPgpKey(PgpSecretKeyRing keyRing) : this(keyRing, OpenPgpImplementation.GetInstance()) {
	}

	/*
	 * Create an {@link OpenPGPKey} instance based on a {@link PGPSecretKeyRing},
	 * a provided {@link OpenPGPImplementation} and its {@link OpenPGPPolicy}.
	 *
	 * @param keyRing        secret key ring
	 * @param implementation OpenPGP implementation
	 */
	public OpenPgpKey(PgpSecretKeyRing keyRing, OpenPgpImplementation implementation) : this(keyRing, implementation, implementation.Policy()) {
	}

	public OpenPgpKey(Collection<OpenPgpKey.OpenPgpSecretKey> secretKeys, OpenPgpImplementation implementation) : this(secretKeys, implementation, implementation.Policy()) {
	}

	public OpenPgpKey(Collection<OpenPgpKey.OpenPgpSecretKey> secretKeys, OpenPgpImplementation implementation, IOpenPgpPolicy policy) : this(FromSecretKeys(secretKeys), implementation, policy) {
	}

	/*
	 * Create an {@link OpenPGPKey} instance based on a {@link PGPSecretKeyRing},
	 * a provided {@link OpenPGPImplementation} and {@link OpenPGPPolicy}.
	 *
	 * @param keyRing        secret key ring
	 * @param implementation OpenPGP implementation
	 * @param policy         OpenPGP policy
	 */
	public OpenPgpKey(PgpSecretKeyRing keyRing, OpenPgpImplementation implementation, IOpenPgpPolicy policy) : base(keyRing, implementation, policy) {
		// Process and map secret keys
		this.secretKeys = new LinkedHashMap<KeyIdentifier, OpenPgpKey.OpenPgpSecretKey>();
		for (Iterator<object> it = GetKeys().Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpComponentKey key = (OpenPgpCertificate.OpenPgpComponentKey)it.Next();
			KeyIdentifier identifier = key.GetKeyIdentifier();
			PgpSecretKey secretKey = keyRing.GetSecretKey(identifier);
			if (secretKey == null) {
				continue;
			}
			secretKeys.Put(identifier, new OpenPgpKey.OpenPgpSecretKey(key, secretKey, implementation.PbeSecretKeyDecryptorBuilderProvider()));
		}
	}

	private static PgpSecretKeyRing FromSecretKeys(Collection<OpenPgpKey.OpenPgpSecretKey> secretKeys) {
		List<PgpSecretKey> pgpSecretKeys = new ArrayList<PgpSecretKey>();
		for (Iterator<object> it = secretKeys.Iterator(); it.HasNext(); ) {
			OpenPgpKey.OpenPgpSecretKey secretKey = (OpenPgpKey.OpenPgpSecretKey)it.Next();
			pgpSecretKeys.Add(secretKey.GetPGPSecretKey());
		}
		return new PgpSecretKeyRing(pgpSecretKeys);
	}

	public override bool IsSecretKey() {
		return true;
	}

	/*
	 * Return the {@link OpenPGPCertificate} of this {@link OpenPGPKey}.
	 *
	 * @return certificate
	 */
	public virtual OpenPgpCertificate ToCertificate() {
		return new OpenPgpCertificate(GetPGPPublicKeyRing(), implementation, policy);
	}

	public override List<OpenPgpCertificate.OpenPgpCertificateComponent> GetComponents() {
		// We go through the list of components returned by OpenPGPCertificate and replace those components
		//  where we have the secret key available
		// contains only public components
		List<OpenPgpCertificate.OpenPgpCertificateComponent> components = base.GetComponents();
		for (int i = components.Size() - 1; i >= 0; i--) {
			OpenPgpCertificate.OpenPgpCertificateComponent component = (OpenPgpCertificate.OpenPgpCertificateComponent)components.Get(i);
			if (component is OpenPgpCertificate.OpenPgpComponentKey) {
				OpenPgpKey.OpenPgpSecretKey secretKey = GetSecretKey((OpenPgpCertificate.OpenPgpComponentKey)component);
				if (secretKey != null) {
					// swap in secret component
					components.Remove(i);
					components.Add(i, secretKey);
				}
			}
		}
		return components;
	}

	/*
	 * Return the {@link OpenPGPSecretKey} of this key's primary key.
	 *
	 * @return primary secret key
	 */
	public virtual OpenPgpKey.OpenPgpSecretKey GetPrimarySecretKey() {
		return GetSecretKey(GetPrimaryKey());
	}

	/*
	 * Return a {@link Map} containing all {@link OpenPGPSecretKey} components (secret subkeys) of the key.
	 *
	 * @return secret key components
	 */
	public virtual Map<KeyIdentifier, OpenPgpKey.OpenPgpSecretKey> GetSecretKeys() {
		return new LinkedHashMap<KeyIdentifier, OpenPgpKey.OpenPgpSecretKey>(secretKeys);
	}

	/*
	 * Return the {@link OpenPGPSecretKey} identified by the passed {@link KeyIdentifier}.
	 *
	 * @param identifier key identifier
	 * @return corresponding secret key or null
	 */
	public virtual OpenPgpKey.OpenPgpSecretKey GetSecretKey(KeyIdentifier identifier) {
		return secretKeys.Get(identifier);
	}

	/*
	 * Return the {@link OpenPGPSecretKey} that corresponds to the passed {@link OpenPGPComponentKey}.
	 *
	 * @param key component key
	 * @return corresponding secret key or null
	 */
	public virtual OpenPgpKey.OpenPgpSecretKey GetSecretKey(OpenPgpCertificate.OpenPgpComponentKey key) {
		return GetSecretKey(key.GetKeyIdentifier());
	}

	/*
	 * Replace the given secret key component.
	 *
	 * @param secretKey secret key
	 */
	internal virtual void ReplaceSecretKey(OpenPgpKey.OpenPgpSecretKey secretKey) {
		keyRing = PgpSecretKeyRing.InsertSecretKey((PgpSecretKeyRing)keyRing, secretKey.rawSecKey);
		secretKeys.Put(secretKey.GetKeyIdentifier(), secretKey);
	}

	public override PgpSecretKeyRing GetPGPKeyRing() {
		return GetPGPSecretKeyRing();
	}

	/*
	 * Return the underlying {@link PGPSecretKeyRing}.
	 *
	 * @return secret key ring
	 */
	public virtual PgpSecretKeyRing GetPGPSecretKeyRing() {
		return (PgpSecretKeyRing)base.GetPGPKeyRing();
	}

	public override byte[] GetEncoded(PacketFormat packetFormat) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, packetFormat);
		GetPGPSecretKeyRing().Encode(pOut);
		pOut.Close();
		return bOut.ToByteArray();
	}

	/*
	 * Secret key component of a {@link org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPPrimaryKey} or
	 * {@link org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPSubkey}.
	 */
	public partial class OpenPgpSecretKey : OpenPgpCertificate.OpenPgpComponentKey {
		internal readonly PgpSecretKey rawSecKey;

		internal readonly OpenPgpCertificate.OpenPgpComponentKey pubKey;

		internal readonly IPbeSecretKeyDecryptorBuilderProvider decryptorBuilderProvider;

		/*
		 * Constructor.
		 *
		 * @param pubKey                   corresponding public key component
		 * @param secKey                   secret key
		 * @param decryptorBuilderProvider for unlocking private keys
		 */
		public OpenPgpSecretKey(OpenPgpCertificate.OpenPgpComponentKey pubKey, PgpSecretKey secKey, IPbeSecretKeyDecryptorBuilderProvider decryptorBuilderProvider) : base(pubKey.GetPGPPublicKey(), pubKey.GetCertificate()) {
			this.decryptorBuilderProvider = decryptorBuilderProvider;
			this.rawSecKey = secKey;
			this.pubKey = pubKey;
		}

		protected internal override OpenPgpCertificate.OpenPgpCertificateComponent GetPublicComponent() {
			// return the public key component to properly map this secret key to its public key component when
			//  the public key component is used as key in a map.
			return pubKey;
		}

		public override bool IsPrimaryKey() {
			return GetPublicKey().IsPrimaryKey();
		}

		public override OpenPgpCertificate.OpenPgpComponentSignature GetLatestSelfSignature(Date evaluationTime) {
			return GetPublicKey().GetLatestSelfSignature(evaluationTime);
		}

		/*
		 * Return the {@link OpenPGPKey} which this {@link OpenPGPSecretKey} belongs to.
		 *
		 * @return OpenPGPKey
		 */
		public virtual OpenPgpKey GetOpenPGPKey() {
			return (OpenPgpKey)GetCertificate();
		}

		public override string ToDetailString() {
			return "Private" + pubKey.ToDetailString();
		}

		/*
		 * Return the underlying {@link PGPSecretKey}.
		 *
		 * @return secret key
		 */
		public virtual PgpSecretKey GetPGPSecretKey() {
			return rawSecKey;
		}

		/*
		 * Return the public {@link OpenPGPComponentKey} corresponding to this {@link OpenPGPSecretKey}.
		 *
		 * @return public component key
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentKey GetPublicKey() {
			return pubKey;
		}

		/*
		 * If true, the secret key is not available in plain and likely needs to be decrypted by providing
		 * a key passphrase.
		 *
		 * @return true if the key is locked
		 */
		public virtual bool IsLocked() {
			return GetPGPSecretKey().S2kUsage != SecretKeyPacket.UsageNone;
		}

		/*
		 * Unlock an unprotected {@link OpenPGPSecretKey}.
		 *
		 * @return unlocked private key
		 * @throws PGPException if the key cannot be unlocked
		 */
		public virtual OpenPgpKey.OpenPgpPrivateKey Unlock() {
			return Unlock((char[])(null));
		}

		/*
		 * Unlock a protected {@link OpenPGPSecretKey}.
		 *
		 * @param passphraseProvider provider for key passphrases
		 * @return unlocked private key
		 * @throws PGPException if the key cannot be unlocked
		 */
		public virtual OpenPgpKey.OpenPgpPrivateKey Unlock(IKeyPassphraseProvider passphraseProvider) {
			if (!IsLocked()) {
				return Unlock((char[])(null));
			}
			return Unlock(passphraseProvider.GetKeyPassword(this));
		}

		/*
		 * Access the {@link PGPKeyPair} by unlocking the potentially locked secret key using the provided
		 * passphrase. Note: If the key is not locked, it is sufficient to pass null as passphrase.
		 *
		 * @param passphrase passphrase or null
		 * @return keypair containing unlocked private key
		 * @throws PGPException if the key cannot be unlocked
		 */
		public virtual OpenPgpKey.OpenPgpPrivateKey Unlock(char[] passphrase) {
			SanitizeProtectionMode();
			PbeSecretKeyDecryptor decryptor = null;
			try {
				if (passphrase != null) {
					decryptor = decryptorBuilderProvider.Provide().Build(passphrase);
				}
				PgpPrivateKey privateKey = GetPGPSecretKey().ExtractPrivateKeyWith(decryptor);
				if (privateKey == null) {
					return null;
				}
				PgpKeyPair unlockedKey = new PgpKeyPair(GetPGPSecretKey().PublicKey, privateKey);
				return new OpenPgpKey.OpenPgpPrivateKey(this, unlockedKey);
			}
			catch (PgpException e) {
				throw new KeyPassphraseException(this, e);
			}
		}

		internal void SanitizeProtectionMode() {
			if (!IsLocked() || GetPGPSecretKey().IsExternalKey()) {
				return;
			}
			PgpSecretKey secretKey = GetPGPSecretKey();
			S2k s2k = secretKey.S2k;
			if (s2k == null) {
				throw new PgpKeyValidationException("Legacy CFB using MD5 is not allowed.");
			}
			if (s2k.Type == S2k.Argon2 && secretKey.S2kUsage != SecretKeyPacket.UsageAead) {
				throw new PgpKeyValidationException("Argon2 without AEAD is not allowed.");
			}
			if (GetVersion() == PublicKeyPacket.Version6) {
				if (secretKey.S2kUsage == SecretKeyPacket.UsageChecksum) {
					throw new PgpKeyValidationException("Version 6 keys MUST NOT use malleable CFB.");
				}
				if (s2k.Type == S2k.Simple) {
					throw new PgpKeyValidationException("Version 6 keys MUST NOT use SIMPLE S2K.");
				}
			}
		}

		/*
		 * Return true if the provided passphrase is correct.
		 * Note: This method will always return false for stripped secret keys.
		 *
		 * @param passphrase passphrase
		 * @return true if the passphrase is correct
		 */
		public virtual bool IsPassphraseCorrect(char[] passphrase) {
			if (passphrase != null && !IsLocked()) {
				return false;
			}
			try {
				OpenPgpKey.OpenPgpPrivateKey privateKey = Unlock(passphrase);
				return privateKey != null && privateKey.unlockedKey != null;
			}
			catch (PgpException e) {
				return false;
			}
		}
	}

	/*
	 * Unlocked {@link OpenPGPSecretKey}.
	 */
	public partial class OpenPgpPrivateKey {
		internal readonly OpenPgpKey.OpenPgpSecretKey secretKey;

		internal readonly PgpKeyPair unlockedKey;

		public OpenPgpPrivateKey(OpenPgpKey.OpenPgpSecretKey secretKey, PgpKeyPair unlockedKey) {
			this.secretKey = secretKey;
			this.unlockedKey = unlockedKey;
		}

		/*
		 * Return the public {@link OpenPGPComponentKey} of this {@link OpenPGPPrivateKey}.
		 *
		 * @return public component key
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentKey GetPublicKey() {
			return secretKey.GetPublicKey();
		}

		/*
		 * Return the {@link OpenPGPSecretKey} in its potentially locked form.
		 *
		 * @return secret key
		 */
		public virtual OpenPgpKey.OpenPgpSecretKey GetSecretKey() {
			return secretKey;
		}

		/*
		 * Return the unlocked {@link PGPKeyPair} containing the decrypted {@link PGPPrivateKey}.
		 *
		 * @return unlocked private key
		 */
		public virtual PgpKeyPair GetKeyPair() {
			return unlockedKey;
		}

		/*
		 * Return the used {@link OpenPGPImplementation}.
		 *
		 * @return implementation
		 */
		internal OpenPgpImplementation GetImplementation() {
			return GetSecretKey().GetOpenPGPKey().implementation;
		}

		/*
		 * Return a NEW instance of the {@link OpenPGPSecretKey} locked with the new passphrase.
		 * If the key was unprotected before, or if it was protected using AEAD, the new instance will be
		 * protected using AEAD as well.
		 *
		 * @param newPassphrase new passphrase
		 * @return new instance of the key, locked with the new passphrase
		 * @throws PGPException if the key cannot be locked
		 */
		public virtual OpenPgpKey.OpenPgpSecretKey ChangePassphrase(char[] newPassphrase) {
			bool useAead = !secretKey.IsLocked() || secretKey.GetPGPSecretKey().S2kUsage == SecretKeyPacket.UsageAead;
			return ChangePassphrase(newPassphrase, GetImplementation(), useAead);
		}

		/*
		 * Return a NEW instance of the {@link OpenPGPSecretKey} locked with the new passphrase.
		 *
		 * @param newPassphrase  new passphrase
		 * @param implementation OpenPGP implementation
		 * @param useAEAD        whether to protect the key using AEAD
		 * @return new instance of the key, locked with the new passphrase
		 * @throws PGPException if the key cannot be locked
		 */
		public virtual OpenPgpKey.OpenPgpSecretKey ChangePassphrase(char[] newPassphrase, OpenPgpImplementation implementation, bool useAEAD) {
			return ChangePassphrase(newPassphrase, implementation.PbeSecretKeyEncryptorFactory(useAEAD));
		}

		/*
		 * Return a NEW instance of the {@link OpenPGPSecretKey} locked with the new passphrase.
		 *
		 * @param newPassphrase       new passphrase
		 * @param keyEncryptorFactory factory for {@link PBESecretKeyEncryptor} instances
		 * @return new instance of the key, locked with the new passphrase
		 * @throws PGPException if the key cannot be locked
		 */
		public virtual OpenPgpKey.OpenPgpSecretKey ChangePassphrase(char[] newPassphrase, IPbeSecretKeyEncryptorFactory keyEncryptorFactory) {
			PbeSecretKeyEncryptor keyEncryptor;
			if (newPassphrase == null || newPassphrase.Length == 0) {
				keyEncryptor = null;
			}
			else {
				keyEncryptor = keyEncryptorFactory.Build(newPassphrase, GetKeyPair().PublicKey.PublicKeyPacket);
			}
			return ChangePassphrase(keyEncryptor);
		}

		/*
		 * Return a NEW instance of the {@link OpenPGPSecretKey} locked using the given {@link PBESecretKeyEncryptor}.
		 *
		 * @param keyEncryptor encryptor
		 * @return new instance of the key, locked with the key encryptor
		 * @throws PGPException if the key cannot be locked
		 */
		public virtual OpenPgpKey.OpenPgpSecretKey ChangePassphrase(PbeSecretKeyEncryptor keyEncryptor) {
			PgpSecretKey encrypted = new PgpSecretKey(GetKeyPair().PrivateKey, GetKeyPair().PublicKey, GetImplementation().PgpDigestCalculatorProvider().Get(IHashAlgorithmTags.SHA1), GetSecretKey().IsPrimaryKey(), keyEncryptor);
			OpenPgpKey.OpenPgpSecretKey sk = new OpenPgpKey.OpenPgpSecretKey(GetSecretKey().GetPublicKey(), encrypted, GetImplementation().PbeSecretKeyDecryptorBuilderProvider());
			sk.SanitizeProtectionMode();
			return sk;
		}

		/*
		 * Return a NEW instance of the {@link OpenPGPSecretKey} with removed passphrase protection.
		 *
		 * @return unlocked new instance of the key
		 * @throws PGPException if the key cannot be unlocked
		 */
		public virtual OpenPgpKey.OpenPgpSecretKey RemovePassphrase() {
			return ChangePassphrase((PbeSecretKeyEncryptor)(null));
		}
	}
}
