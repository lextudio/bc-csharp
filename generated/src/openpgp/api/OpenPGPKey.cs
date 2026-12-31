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

/// <summary>
/// An <see cref="OpenPgpKey"/> (TSK - transferable secret key) is the pendant to an <see cref="OpenPgpCertificate"/>,
/// but containing the secret key material in addition to the public components.
/// It consists of one or multiple <see cref="OpenPgpKey.OpenPgpSecretKey"/> objects.
/// </summary>
public partial class OpenPgpKey : OpenPgpCertificate {
	// This class extends OpenPGPCertificate, but also holds secret key components in a dedicated map.
	private readonly Map<KeyIdentifier, OpenPgpKey.OpenPgpSecretKey> secretKeys;

	/// <summary>
	/// Create an <see cref="OpenPgpKey"/> instance based on a <see cref="PgpSecretKeyRing"/>.
	/// The <see cref="OpenPgpImplementation"/> will be acquired by invoking <see cref="OpenPgpImplementation.Instance"/>.
	/// </summary>
	/// <param name="keyRing">secret key ring</param>
	public OpenPgpKey(PgpSecretKeyRing keyRing) : this(keyRing, OpenPgpImplementation.Instance) {
	}

	/// <summary>
	/// Create an <see cref="OpenPgpKey"/> instance based on a <see cref="PgpSecretKeyRing"/>,
	/// a provided <see cref="OpenPgpImplementation"/> and its <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	/// <param name="keyRing">secret key ring</param>
	/// <param name="implementation">OpenPGP implementation</param>
	public OpenPgpKey(PgpSecretKeyRing keyRing, OpenPgpImplementation implementation) : this(keyRing, implementation, implementation.Policy()) {
	}

	public OpenPgpKey(Collection<OpenPgpKey.OpenPgpSecretKey> secretKeys, OpenPgpImplementation implementation) : this(secretKeys, implementation, implementation.Policy()) {
	}

	public OpenPgpKey(Collection<OpenPgpKey.OpenPgpSecretKey> secretKeys, OpenPgpImplementation implementation, IOpenPgpPolicy policy) : this(FromSecretKeys(secretKeys), implementation, policy) {
	}

	/// <summary>
	/// Create an <see cref="OpenPgpKey"/> instance based on a <see cref="PgpSecretKeyRing"/>,
	/// a provided <see cref="OpenPgpImplementation"/> and <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	/// <param name="keyRing">secret key ring</param>
	/// <param name="implementation">OpenPGP implementation</param>
	/// <param name="policy">OpenPGP policy</param>
	public OpenPgpKey(PgpSecretKeyRing keyRing, OpenPgpImplementation implementation, IOpenPgpPolicy policy) : base(keyRing, implementation, policy) {
		// Process and map secret keys
		this.secretKeys = new LinkedHashMap<KeyIdentifier, OpenPgpKey.OpenPgpSecretKey>();
		for (Iterator<object> it = Keys.Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpComponentKey key = (OpenPgpCertificate.OpenPgpComponentKey)it.Next();
			KeyIdentifier identifier = key.KeyIdentifier;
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
			pgpSecretKeys.Add(secretKey.PGPSecretKey);
		}
		return new PgpSecretKeyRing(pgpSecretKeys);
	}

	public override bool IsSecretKey {
		get {
			return true;
		}
	}

	/// <summary>Return the <see cref="OpenPgpCertificate"/> of this <see cref="OpenPgpKey"/>.</summary>
	/// <returns>certificate</returns>
	public virtual OpenPgpCertificate ToCertificate() {
		return new OpenPgpCertificate(PGPPublicKeyRing, implementation, policy);
	}

	public override List<OpenPgpCertificate.OpenPgpCertificateComponent> Components {
		get {
			// We go through the list of components returned by OpenPGPCertificate and replace those components
			//  where we have the secret key available
			// contains only public components
			List<OpenPgpCertificate.OpenPgpCertificateComponent> components = base.Components;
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
	}

	/// <summary>Return the <see cref="OpenPgpKey.OpenPgpSecretKey"/> of this key's primary key.</summary>
	/// <value>primary secret key</value>
	public virtual OpenPgpKey.OpenPgpSecretKey PrimarySecretKey {
		get {
			return GetSecretKey(PrimaryKey);
		}
	}

	/// <summary>
	/// Return a <c>Map</c> containing all <see cref="OpenPgpKey.OpenPgpSecretKey"/> components (secret subkeys) of the key.
	/// </summary>
	/// <value>secret key components</value>
	public virtual Map<KeyIdentifier, OpenPgpKey.OpenPgpSecretKey> SecretKeys {
		get {
			return new LinkedHashMap<KeyIdentifier, OpenPgpKey.OpenPgpSecretKey>(secretKeys);
		}
	}

	/// <summary>
	/// Return the <see cref="OpenPgpKey.OpenPgpSecretKey"/> identified by the passed <see cref="KeyIdentifier"/>.
	/// </summary>
	/// <param name="identifier">key identifier</param>
	/// <returns>corresponding secret key or null</returns>
	public virtual OpenPgpKey.OpenPgpSecretKey GetSecretKey(KeyIdentifier identifier) {
		return secretKeys.Get(identifier);
	}

	/// <summary>
	/// Return the <see cref="OpenPgpKey.OpenPgpSecretKey"/> that corresponds to the passed <see cref="OpenPgpCertificate.OpenPgpComponentKey"/>.
	/// </summary>
	/// <param name="key">component key</param>
	/// <returns>corresponding secret key or null</returns>
	public virtual OpenPgpKey.OpenPgpSecretKey GetSecretKey(OpenPgpCertificate.OpenPgpComponentKey key) {
		return GetSecretKey(key.KeyIdentifier);
	}

	/// <summary>Replace the given secret key component.</summary>
	/// <param name="secretKey">secret key</param>
	internal virtual void ReplaceSecretKey(OpenPgpKey.OpenPgpSecretKey secretKey) {
		keyRing = PgpSecretKeyRing.InsertSecretKey((PgpSecretKeyRing)keyRing, secretKey.rawSecKey);
		secretKeys.Put(secretKey.KeyIdentifier, secretKey);
	}

	public override PgpSecretKeyRing PGPKeyRing {
		get {
			return PGPSecretKeyRing;
		}
	}

	/// <summary>Return the underlying <see cref="PgpSecretKeyRing"/>.</summary>
	/// <value>secret key ring</value>
	public virtual PgpSecretKeyRing PGPSecretKeyRing {
		get {
			return (PgpSecretKeyRing)base.PGPKeyRing;
		}
	}

	public override byte[] GetEncoded(PacketFormat packetFormat) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, packetFormat);
		PGPSecretKeyRing.Encode(pOut);
		pOut.Close();
		return bOut.ToByteArray();
	}

	/// <summary>
	/// Secret key component of a <see cref="OpenPgpCertificate.OpenPgpPrimaryKey"/> or
	/// <see cref="OpenPgpCertificate.OpenPgpSubkey"/>.
	/// </summary>
	public partial class OpenPgpSecretKey : OpenPgpCertificate.OpenPgpComponentKey {
		internal readonly PgpSecretKey rawSecKey;

		internal readonly OpenPgpCertificate.OpenPgpComponentKey pubKey;

		internal readonly IPbeSecretKeyDecryptorBuilderProvider decryptorBuilderProvider;

		/// <summary>Constructor.</summary>
		/// <param name="pubKey">corresponding public key component</param>
		/// <param name="secKey">secret key</param>
		/// <param name="decryptorBuilderProvider">for unlocking private keys</param>
		public OpenPgpSecretKey(OpenPgpCertificate.OpenPgpComponentKey pubKey, PgpSecretKey secKey, IPbeSecretKeyDecryptorBuilderProvider decryptorBuilderProvider) : base(pubKey.PGPPublicKey, pubKey.Certificate) {
			this.decryptorBuilderProvider = decryptorBuilderProvider;
			this.rawSecKey = secKey;
			this.pubKey = pubKey;
		}

		protected internal override OpenPgpCertificate.OpenPgpCertificateComponent PublicComponent {
			get {
				// return the public key component to properly map this secret key to its public key component when
				//  the public key component is used as key in a map.
				return pubKey;
			}
		}

		public override bool IsPrimaryKey {
			get {
				return PublicKey.IsPrimaryKey;
			}
		}

		public override OpenPgpCertificate.OpenPgpComponentSignature GetLatestSelfSignature(Date evaluationTime) {
			return PublicKey.GetLatestSelfSignature(evaluationTime);
		}

		/// <summary>
		/// Return the <see cref="OpenPgpKey"/> which this <see cref="OpenPgpKey.OpenPgpSecretKey"/> belongs to.
		/// </summary>
		/// <value>OpenPGPKey</value>
		public virtual OpenPgpKey OpenPGPKey {
			get {
				return (OpenPgpKey)Certificate;
			}
		}

		public override string ToDetailString() {
			return "Private" + pubKey.ToDetailString();
		}

		/// <summary>Return the underlying <see cref="PgpSecretKey"/>.</summary>
		/// <value>secret key</value>
		public virtual PgpSecretKey PGPSecretKey {
			get {
				return rawSecKey;
			}
		}

		/// <summary>
		/// Return the public <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> corresponding to this <see cref="OpenPgpKey.OpenPgpSecretKey"/>.
		/// </summary>
		/// <value>public component key</value>
		public virtual OpenPgpCertificate.OpenPgpComponentKey PublicKey {
			get {
				return pubKey;
			}
		}

		/// <summary>
		/// If true, the secret key is not available in plain and likely needs to be decrypted by providing
		/// a key passphrase.
		/// </summary>
		/// <value>true if the key is locked</value>
		public virtual bool IsLocked {
			get {
				return PGPSecretKey.S2kUsage != SecretKeyPacket.UsageNone;
			}
		}

		/// <summary>Unlock an unprotected <see cref="OpenPgpKey.OpenPgpSecretKey"/>.</summary>
		/// <returns>unlocked private key</returns>
		/// <exception cref="PgpException">if the key cannot be unlocked</exception>
		public virtual OpenPgpKey.OpenPgpPrivateKey Unlock() {
			return Unlock((char[])(null));
		}

		/// <summary>Unlock a protected <see cref="OpenPgpKey.OpenPgpSecretKey"/>.</summary>
		/// <param name="passphraseProvider">provider for key passphrases</param>
		/// <returns>unlocked private key</returns>
		/// <exception cref="PgpException">if the key cannot be unlocked</exception>
		public virtual OpenPgpKey.OpenPgpPrivateKey Unlock(IKeyPassphraseProvider passphraseProvider) {
			if (!this.IsLocked) {
				return Unlock((char[])(null));
			}
			return Unlock(passphraseProvider.GetKeyPassword(this));
		}

		/// <summary>
		/// Access the <see cref="PgpKeyPair"/> by unlocking the potentially locked secret key using the provided
		/// passphrase. Note: If the key is not locked, it is sufficient to pass null as passphrase.
		/// </summary>
		/// <param name="passphrase">passphrase or null</param>
		/// <returns>keypair containing unlocked private key</returns>
		/// <exception cref="PgpException">if the key cannot be unlocked</exception>
		public virtual OpenPgpKey.OpenPgpPrivateKey Unlock(char[] passphrase) {
			SanitizeProtectionMode();
			PbeSecretKeyDecryptor decryptor = null;
			try {
				if (passphrase != null) {
					decryptor = decryptorBuilderProvider.Provide().Build(passphrase);
				}
				PgpPrivateKey privateKey = PGPSecretKey.ExtractPrivateKeyWith(decryptor);
				if (privateKey == null) {
					return null;
				}
				PgpKeyPair unlockedKey = new PgpKeyPair(PGPSecretKey.PublicKey, privateKey);
				return new OpenPgpKey.OpenPgpPrivateKey(this, unlockedKey);
			}
			catch (PgpException e) {
				throw new KeyPassphraseException(this, e);
			}
		}

		internal void SanitizeProtectionMode() {
			if (!this.IsLocked || PGPSecretKey.IsExternalKey) {
				return;
			}
			PgpSecretKey secretKey = PGPSecretKey;
			S2k s2k = secretKey.S2k;
			if (s2k == null) {
				throw new PgpKeyValidationException("Legacy CFB using MD5 is not allowed.");
			}
			if (s2k.Type == S2k.Argon2 && secretKey.S2kUsage != SecretKeyPacket.UsageAead) {
				throw new PgpKeyValidationException("Argon2 without AEAD is not allowed.");
			}
			if (Version == PublicKeyPacket.Version6) {
				if (secretKey.S2kUsage == SecretKeyPacket.UsageChecksum) {
					throw new PgpKeyValidationException("Version 6 keys MUST NOT use malleable CFB.");
				}
				if (s2k.Type == S2k.Simple) {
					throw new PgpKeyValidationException("Version 6 keys MUST NOT use SIMPLE S2K.");
				}
			}
		}

		/// <summary>
		/// Return true if the provided passphrase is correct.
		/// Note: This method will always return false for stripped secret keys.
		/// </summary>
		/// <param name="passphrase">passphrase</param>
		/// <returns>true if the passphrase is correct</returns>
		public virtual bool IsPassphraseCorrect(char[] passphrase) {
			if (passphrase != null && !this.IsLocked) {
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

	/// <summary>Unlocked <see cref="OpenPgpKey.OpenPgpSecretKey"/>.</summary>
	public partial class OpenPgpPrivateKey {
		internal readonly OpenPgpKey.OpenPgpSecretKey secretKey;

		internal readonly PgpKeyPair unlockedKey;

		public OpenPgpPrivateKey(OpenPgpKey.OpenPgpSecretKey secretKey, PgpKeyPair unlockedKey) {
			this.secretKey = secretKey;
			this.unlockedKey = unlockedKey;
		}

		/// <summary>
		/// Return the public <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> of this <see cref="OpenPgpKey.OpenPgpPrivateKey"/>.
		/// </summary>
		/// <value>public component key</value>
		public virtual OpenPgpCertificate.OpenPgpComponentKey PublicKey {
			get {
				return secretKey.PublicKey;
			}
		}

		/// <summary>Return the <see cref="OpenPgpKey.OpenPgpSecretKey"/> in its potentially locked form.</summary>
		/// <value>secret key</value>
		public virtual OpenPgpKey.OpenPgpSecretKey SecretKey {
			get {
				return secretKey;
			}
		}

		/// <summary>
		/// Return the unlocked <see cref="PgpKeyPair"/> containing the decrypted <see cref="PgpPrivateKey"/>.
		/// </summary>
		/// <value>unlocked private key</value>
		public virtual PgpKeyPair KeyPair {
			get {
				return unlockedKey;
			}
		}

		/// <summary>Return the used <see cref="OpenPgpImplementation"/>.</summary>
		/// <returns>implementation</returns>
		internal OpenPgpImplementation GetImplementation() {
			return SecretKey.OpenPGPKey.implementation;
		}

		/// <summary>
		/// Return a NEW instance of the <see cref="OpenPgpKey.OpenPgpSecretKey"/> locked with the new passphrase.
		/// If the key was unprotected before, or if it was protected using AEAD, the new instance will be
		/// protected using AEAD as well.
		/// </summary>
		/// <param name="newPassphrase">new passphrase</param>
		/// <returns>new instance of the key, locked with the new passphrase</returns>
		/// <exception cref="PgpException">if the key cannot be locked</exception>
		public virtual OpenPgpKey.OpenPgpSecretKey ChangePassphrase(char[] newPassphrase) {
			bool useAead = !secretKey.IsLocked || secretKey.PGPSecretKey.S2kUsage == SecretKeyPacket.UsageAead;
			return ChangePassphrase(newPassphrase, GetImplementation(), useAead);
		}

		/// <summary>
		/// Return a NEW instance of the <see cref="OpenPgpKey.OpenPgpSecretKey"/> locked with the new passphrase.
		/// </summary>
		/// <param name="newPassphrase">new passphrase</param>
		/// <param name="implementation">OpenPGP implementation</param>
		/// <param name="useAEAD">whether to protect the key using AEAD</param>
		/// <returns>new instance of the key, locked with the new passphrase</returns>
		/// <exception cref="PgpException">if the key cannot be locked</exception>
		public virtual OpenPgpKey.OpenPgpSecretKey ChangePassphrase(char[] newPassphrase, OpenPgpImplementation implementation, bool useAEAD) {
			return ChangePassphrase(newPassphrase, implementation.PbeSecretKeyEncryptorFactory(useAEAD));
		}

		/// <summary>
		/// Return a NEW instance of the <see cref="OpenPgpKey.OpenPgpSecretKey"/> locked with the new passphrase.
		/// </summary>
		/// <param name="newPassphrase">new passphrase</param>
		/// <param name="keyEncryptorFactory">factory for <see cref="PbeSecretKeyEncryptor"/> instances</param>
		/// <returns>new instance of the key, locked with the new passphrase</returns>
		/// <exception cref="PgpException">if the key cannot be locked</exception>
		public virtual OpenPgpKey.OpenPgpSecretKey ChangePassphrase(char[] newPassphrase, IPbeSecretKeyEncryptorFactory keyEncryptorFactory) {
			PbeSecretKeyEncryptor keyEncryptor;
			if (newPassphrase == null || newPassphrase.Length == 0) {
				keyEncryptor = null;
			}
			else {
				keyEncryptor = keyEncryptorFactory.Build(newPassphrase, KeyPair.PublicKey.PublicKeyPacket);
			}
			return ChangePassphrase(keyEncryptor);
		}

		/// <summary>
		/// Return a NEW instance of the <see cref="OpenPgpKey.OpenPgpSecretKey"/> locked using the given <see cref="PbeSecretKeyEncryptor"/>.
		/// </summary>
		/// <param name="keyEncryptor">encryptor</param>
		/// <returns>new instance of the key, locked with the key encryptor</returns>
		/// <exception cref="PgpException">if the key cannot be locked</exception>
		public virtual OpenPgpKey.OpenPgpSecretKey ChangePassphrase(PbeSecretKeyEncryptor keyEncryptor) {
			PgpSecretKey encrypted = new PgpSecretKey(KeyPair.PrivateKey, KeyPair.PublicKey, GetImplementation().PgpDigestCalculatorProvider().Get(IHashAlgorithmTags.Sha1), SecretKey.IsPrimaryKey, keyEncryptor);
			OpenPgpKey.OpenPgpSecretKey sk = new OpenPgpKey.OpenPgpSecretKey(SecretKey.PublicKey, encrypted, GetImplementation().PbeSecretKeyDecryptorBuilderProvider());
			sk.SanitizeProtectionMode();
			return sk;
		}

		/// <summary>
		/// Return a NEW instance of the <see cref="OpenPgpKey.OpenPgpSecretKey"/> with removed passphrase protection.
		/// </summary>
		/// <returns>unlocked new instance of the key</returns>
		/// <exception cref="PgpException">if the key cannot be unlocked</exception>
		public virtual OpenPgpKey.OpenPgpSecretKey RemovePassphrase() {
			return ChangePassphrase((PbeSecretKeyEncryptor)(null));
		}
	}
}
