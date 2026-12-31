namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using KeyFlags = Org.BouncyCastle.Bcpg.Sig.KeyFlags;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using OpenPgpKeyException = Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception.OpenPgpKeyException;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpKeyPairGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPairGenerator;
using PgpKeyValidationException = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyValidationException;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpPublicKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKeyRing;
using PgpSecretKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKey;
using PgpSecretKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyRing;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureGenerator;
using PgpSignatureSubpacketGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketGenerator;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;

public partial class OpenPgpKeyEditor : AbstractOpenPgpKeySignatureGenerator<OpenPgpKeyEditor> {
	private readonly IKeyPassphraseProvider passphraseProvider;

	private OpenPgpKey key;

	// the unlocked primary key, or null when the primary key is held externally, on a card or token
	private readonly OpenPgpKey.OpenPgpPrivateKey primaryKey;

	public OpenPgpKeyEditor(OpenPgpKey key, IKeyPassphraseProvider passphraseProvider) : this(key, passphraseProvider, key.implementation) {
	}

	public OpenPgpKeyEditor(OpenPgpKey key, IKeyPassphraseProvider passphraseProvider, OpenPgpImplementation implementation) : this(key, passphraseProvider, implementation, implementation.Policy()) {
	}

	public OpenPgpKeyEditor(OpenPgpKey key, IKeyPassphraseProvider passphraseProvider, OpenPgpImplementation implementation, IOpenPgpPolicy policy) : base(implementation, policy) {
		this.key = key;
		this.passphraseProvider = passphraseProvider;
		OpenPgpKey.OpenPgpSecretKey primarySecretKey = key.PrimarySecretKey;
		if (primarySecretKey.PGPSecretKey.IsExternalKey) {
			// signed for by a factory added with addCustomPGPContentSignerBuilderProviderFactory, when an edit is made
			this.primaryKey = null;
		}
		else if (primarySecretKey.IsLocked) {
			this.primaryKey = primarySecretKey.Unlock(passphraseProvider);
		}
		else {
			this.primaryKey = primarySecretKey.Unlock();
		}
	}

	/// <summary>
	/// Return a signature generator for a signature by the primary key: the primary key unlocked when this
	/// editor was constructed, or for a primary key held externally, one of the factories added with
	/// <see cref="AbstractOpenPgpKeySignatureGenerator{T}.AddCustomPGPContentSignerBuilderProviderFactory"/>. The operation, if any, is applied to the hashed
	/// subpackets before the function the parameters carry, so a caller's function is applied as well.
	/// </summary>
	private PgpSignatureGenerator PrimarySignatureGenerator(SignatureParameters parameters, Utils.IHashedSubpacketsOperation operation) {
		if (primaryKey != null) {
			return Utils.GetPgpSignatureGenerator(implementation, key.PrimaryKey.PGPPublicKey, primaryKey.KeyPair.PrivateKey, parameters, parameters.SignatureCreationTime, operation);
		}
		return InitExternalSignatureGenerator(parameters, key.PrimarySecretKey, passphraseProvider, operation);
	}

	public virtual OpenPgpKeyEditor AddDirectKeySignature(SignatureParameters.ICallback signatureCallback) {
		SignatureParameters parameters = Utils.ApplySignatureParameters(signatureCallback, SignatureParameters.DirectKeySignature(policy));
		if (parameters != null) {
			PgpPublicKey publicPrimaryKey = key.PrimaryKey.PGPPublicKey;
			PgpSignatureGenerator dkSigGen = PrimarySignatureGenerator(parameters, null);
			PgpPublicKey pubKey = Utils.InjectCertification(publicPrimaryKey, dkSigGen);
			this.key = GenerateOpenPGPKey(pubKey);
		}
		return this;
	}

	/// <summary>
	/// Add a user-id to the primary key.
	/// If the key already contains the given user-id, a new certification signature will be added to the user-id.
	/// </summary>
	/// <param name="userId">user-id</param>
	/// <returns>this</returns>
	/// <exception cref="PgpException">if the key cannot be modified</exception>
	public virtual OpenPgpKeyEditor AddUserId(string userId) {
		return AddUserId(userId, null);
	}

	/// <summary>
	/// Add a user-id to the primary key, modifying the contents of the certification signature using the given
	/// <see cref="SignatureParameters.ICallback"/>.
	/// If the key already contains the given user-id, a new certification signature will be added to the user-id.
	/// </summary>
	/// <param name="userId">user-id</param>
	/// <param name="signatureCallback">callback to modify the certification signature contents</param>
	/// <returns>this</returns>
	/// <exception cref="PgpException">if the key cannot be modified</exception>
	public virtual OpenPgpKeyEditor AddUserId(string userId, SignatureParameters.ICallback signatureCallback) {
		// care needs to run with Java 5
		if (userId == null || userId.TrimAscii().Length == 0) {
			throw new System.ArgumentException("User-ID cannot be null or empty.");
		}
		SignatureParameters parameters = Utils.ApplySignatureParameters(signatureCallback, SignatureParameters.Certification(policy));
		if (parameters != null) {
			PgpPublicKey publicPrimaryKey = key.PrimaryKey.PGPPublicKey;
			PgpSignatureGenerator uidSigGen = PrimarySignatureGenerator(parameters, null);
			this.key = GenerateOpenPGPKey(Utils.InjectCertification(userId, publicPrimaryKey, uidSigGen));
		}
		return this;
	}

	/// <summary>Revoke the given <see cref="OpenPgpCertificate.OpenPgpIdentityComponent"/>.</summary>
	/// <param name="identity">user-id to be revoked</param>
	/// <returns>this</returns>
	/// <exception cref="PgpException">if the key cannot be modified</exception>
	public virtual OpenPgpKeyEditor RevokeIdentity(OpenPgpCertificate.OpenPgpIdentityComponent identity) {
		return RevokeIdentity(identity, null);
	}

	/// <summary>
	/// Revoke the given <see cref="OpenPgpCertificate.OpenPgpUserId"/>, allowing modification of the revocation signature
	/// using the given <see cref="SignatureParameters.ICallback"/>.
	/// </summary>
	/// <param name="identity">user-id to revoke</param>
	/// <param name="signatureCallback">callback to modify the revocation signature contents</param>
	/// <returns>this</returns>
	/// <exception cref="PgpException">if the key cannot be modified</exception>
	public virtual OpenPgpKeyEditor RevokeIdentity(OpenPgpCertificate.OpenPgpIdentityComponent identity, SignatureParameters.ICallback signatureCallback) {
		if (!key.Components.Contains(identity)) {
			throw new System.ArgumentException("UserID or UserAttribute is not part of the certificate.");
		}
		SignatureParameters parameters = Utils.ApplySignatureParameters(signatureCallback, SignatureParameters.CertificationRevocation(policy));
		if (parameters != null) {
			PgpPublicKey publicPrimaryKey = key.PrimaryKey.PGPPublicKey;
			PgpSignatureGenerator idSigGen = PrimarySignatureGenerator(parameters, null);
			// Inject signature into the certificate
			PgpPublicKey pubKey;
			if (identity is OpenPgpCertificate.OpenPgpUserId) {
				OpenPgpCertificate.OpenPgpUserId userId = (OpenPgpCertificate.OpenPgpUserId)identity;
				pubKey = Utils.InjectCertification(userId.RawUserId, publicPrimaryKey, idSigGen);
			}
			else {
				OpenPgpCertificate.OpenPgpUserAttribute userAttribute = (OpenPgpCertificate.OpenPgpUserAttribute)identity;
				PgpSignature uattrSig = idSigGen.GenerateCertification(userAttribute.UserAttribute, publicPrimaryKey);
				pubKey = PgpPublicKey.AddCertification(publicPrimaryKey, userAttribute.UserAttribute, uattrSig);
			}
			this.key = GenerateOpenPGPKey(pubKey);
		}
		return this;
	}

	public virtual OpenPgpKeyEditor AddEncryptionSubkey() {
		return AddEncryptionSubkey(IKeyPairGeneratorCallback.Util.EncryptionKey());
	}

	public virtual OpenPgpKeyEditor AddEncryptionSubkey(IKeyPairGeneratorCallback keyGenCallback) {
		return AddEncryptionSubkey(keyGenCallback, key.PrimaryKey.Version, new Date());
	}

	public virtual OpenPgpKeyEditor AddEncryptionSubkey(IKeyPairGeneratorCallback keyGenCallback, int version, Date creationTime) {
		PgpKeyPairGenerator kpGen = implementation.PgpKeyPairGeneratorProvider().Get(version, creationTime);
		return AddEncryptionSubkey(keyGenCallback.GenerateFrom(kpGen), null);
	}

	internal sealed class IHashedSubpacketsOperation_1 : Utils.IHashedSubpacketsOperation {
		internal IHashedSubpacketsOperation_1(OpenPgpKeyEditor outer_) {
			this.outer_ = outer_;
		}

		public void Operate(PgpSignatureSubpacketGenerator hashedSubpackets) {
			hashedSubpackets.SetKeyFlags(KeyFlags.EncryptStorage | KeyFlags.EncryptComms);
		}

		internal readonly OpenPgpKeyEditor outer_;
	}

	public virtual OpenPgpKeyEditor AddEncryptionSubkey(PgpKeyPair encryptionSubkey, SignatureParameters.ICallback bindingSigCallback) {
		if (!encryptionSubkey.PublicKey.IsEncryptionKey) {
			throw new PgpKeyValidationException("Provided subkey is not encryption-capable.");
		}
		UpdateKey(encryptionSubkey, bindingSigCallback, key.PrimaryKey.PGPPublicKey, new IHashedSubpacketsOperation_1(this));
		return this;
	}

	public virtual OpenPgpKeyEditor AddSigningSubkey() {
		return AddSigningSubkey(IKeyPairGeneratorCallback.Util.SigningKey());
	}

	public virtual OpenPgpKeyEditor AddSigningSubkey(IKeyPairGeneratorCallback keyGenCallback) {
		return AddSigningSubkey(keyGenCallback, key.PrimaryKey.Version, new Date());
	}

	public virtual OpenPgpKeyEditor AddSigningSubkey(IKeyPairGeneratorCallback keyGenCallback, int version, Date creationTime) {
		PgpKeyPairGenerator kpGen = implementation.PgpKeyPairGeneratorProvider().Get(version, creationTime);
		return AddSigningSubkey(keyGenCallback.GenerateFrom(kpGen), null, null);
	}

	internal sealed class IHashedSubpacketsOperation_2 : Utils.IHashedSubpacketsOperation {
		internal IHashedSubpacketsOperation_2(OpenPgpKeyEditor outer_, PgpSignature val_backSig) {
			this.outer_ = outer_;
			this.val_backSig = val_backSig;
		}

		public void Operate(PgpSignatureSubpacketGenerator hashedSubpackets) {
			hashedSubpackets.SetKeyFlags(KeyFlags.SignData);
			Utils.AddEmbeddedSiganture(val_backSig, hashedSubpackets);
		}

		internal readonly PgpSignature val_backSig;

		internal readonly OpenPgpKeyEditor outer_;
	}

	public virtual OpenPgpKeyEditor AddSigningSubkey(PgpKeyPair signingSubkey, SignatureParameters.ICallback bindingSigCallback, SignatureParameters.ICallback backSigCallback) {
		if (!PublicKeyUtils.IsSigningAlgorithm(((int)signingSubkey.PublicKey.Algorithm))) {
			throw new PgpKeyValidationException("Provided subkey is not signing-capable.");
		}
		SignatureParameters backSigParameters = Utils.ApplySignatureParameters(backSigCallback, SignatureParameters.PrimaryKeyBinding(policy));
		PgpPublicKey publicPrimaryKey = key.PrimaryKey.PGPPublicKey;
		PgpSignature backSig = Utils.GetBackSignature(signingSubkey, backSigParameters, publicPrimaryKey, implementation, backSigParameters.SignatureCreationTime);
		UpdateKey(signingSubkey, bindingSigCallback, publicPrimaryKey, new IHashedSubpacketsOperation_2(this, backSig));
		return this;
	}

	internal sealed class IHashedSubpacketsOperation_3 : Utils.IHashedSubpacketsOperation {
		internal IHashedSubpacketsOperation_3(OpenPgpKeyEditor outer_, PgpSignature val_backSig) {
			this.outer_ = outer_;
			this.val_backSig = val_backSig;
		}

		public void Operate(PgpSignatureSubpacketGenerator hashedSubpackets) {
			Utils.AddEmbeddedSiganture(val_backSig, hashedSubpackets);
		}

		internal readonly PgpSignature val_backSig;

		internal readonly OpenPgpKeyEditor outer_;
	}

	/// <summary>
	/// Add a component key to the certificate.
	/// The bindingSigCallback can be used to modify the subkey binding signature.
	/// If it is null, no subkey binding signature will be generated.
	/// The backSigCallback can be used to modify the embedded primary key binding signature.
	/// If it is null, no primary key binding signature will be generated.
	/// You MUST only pass a non-null value here, if the subkey is capable of creating signatures.
	/// </summary>
	/// <param name="subkey">component key</param>
	/// <param name="bindingSigCallback">callback to modify the subkey binding signature</param>
	/// <param name="backSigCallback">callback to modify the embedded primary key binding signature</param>
	/// <returns>this</returns>
	/// <exception cref="PgpException"></exception>
	public virtual OpenPgpKeyEditor AddSubkey(PgpKeyPair subkey, SignatureParameters.ICallback bindingSigCallback, SignatureParameters.ICallback backSigCallback) {
		if (PublicKeyUtils.IsSigningAlgorithm(((int)subkey.PublicKey.Algorithm)) && backSigCallback != null) {
			throw new PgpKeyValidationException("Provided subkey is not signing-capable, so we cannot create a back-signature.");
		}
		PgpPublicKey publicSubKey = subkey.PublicKey;
		SignatureParameters backSigParameters = Utils.ApplySignatureParameters(backSigCallback, SignatureParameters.PrimaryKeyBinding(policy));
		PgpPublicKey publicPrimaryKey = key.PrimaryKey.PGPPublicKey;
		PgpSignature backSig = Utils.GetBackSignature(subkey, backSigParameters, publicPrimaryKey, implementation, null);
		SignatureParameters parameters = Utils.ApplySignatureParameters(bindingSigCallback, SignatureParameters.SubkeyBinding(policy));
		if (parameters != null) {
			PgpSignatureGenerator subKeySigGen = PrimarySignatureGenerator(parameters, new IHashedSubpacketsOperation_3(this, backSig));
			// Inject signature into the certificate
			publicSubKey = Utils.InjectCertification(publicSubKey, subKeySigGen, publicPrimaryKey);
		}
		this.key = GenerateOpenPGPKey(subkey, publicSubKey);
		return this;
	}

	public virtual OpenPgpKeyEditor RevokeComponentKey(OpenPgpCertificate.OpenPgpComponentKey componentKey) {
		return RevokeComponentKey(componentKey, null);
	}

	public virtual OpenPgpKeyEditor RevokeComponentKey(OpenPgpCertificate.OpenPgpComponentKey componentKey, SignatureParameters.ICallback revocationSignatureCallback) {
		bool contained = key.GetKey(componentKey.KeyIdentifier) != null;
		if (!contained) {
			throw new System.ArgumentException("Provided component key is not part of the OpenPGP key.");
		}
		bool isSubkeyRevocation = !componentKey.KeyIdentifier.Equals(key.KeyIdentifier);
		SignatureParameters parameters;
		if (isSubkeyRevocation) {
			// Generate Subkey Revocation Signature
			parameters = SignatureParameters.SubkeyRevocation(policy);
		}
		else {
			// Generate Key Revocation Signature
			parameters = SignatureParameters.KeyRevocation(policy);
		}
		parameters = Utils.ApplySignatureParameters(revocationSignatureCallback, parameters);
		PgpPublicKey publicPrimaryKey = key.PrimaryKey.PGPPublicKey;
		PgpSignatureGenerator revGen = PrimarySignatureGenerator(parameters, null);
		if (isSubkeyRevocation) {
			publicPrimaryKey = Utils.InjectCertification(componentKey.PGPPublicKey, revGen, publicPrimaryKey);
		}
		else {
			publicPrimaryKey = Utils.InjectCertification(publicPrimaryKey, revGen);
		}
		this.key = GenerateOpenPGPKey(publicPrimaryKey);
		return this;
	}

	public virtual OpenPgpKeyEditor RevokeKey() {
		return RevokeKey(null);
	}

	public virtual OpenPgpKeyEditor RevokeKey(SignatureParameters.ICallback revocationSignatureCallback) {
		return RevokeComponentKey(key.PrimaryKey, revocationSignatureCallback);
	}

	/// <summary>Change the passphrase of the given component key.</summary>
	/// <param name="componentKeyIdentifier">identifier of the component key, whose passphrase shall be changed</param>
	/// <param name="oldPassphrase">old passphrase (or null)</param>
	/// <param name="newPassphrase">new passphrase (or null)</param>
	/// <param name="useAEAD">whether to use AEAD</param>
	/// <returns>this</returns>
	/// <exception cref="OpenPgpKeyException">if the secret component of the component key is missing</exception>
	/// <exception cref="PgpException">if the key passphrase cannot be changed</exception>
	public virtual OpenPgpKeyEditor ChangePassphrase(KeyIdentifier componentKeyIdentifier, char[] oldPassphrase, char[] newPassphrase, bool useAEAD) {
		OpenPgpKey.OpenPgpSecretKey secretKey = key.GetSecretKey(componentKeyIdentifier);
		if (secretKey == null) {
			throw new OpenPgpKeyException(key, "Secret component key " + componentKeyIdentifier + " is missing from the key.");
		}
		if (secretKey.PGPSecretKey.IsExternalKey) {
			throw new OpenPgpKeyException(key, "Secret component key " + componentKeyIdentifier + " is external. Cannot change its passphrase here.");
		}
		OpenPgpKey.OpenPgpPrivateKey privateKey = secretKey.Unlock(oldPassphrase);
		secretKey = privateKey.ChangePassphrase(newPassphrase, implementation, useAEAD);
		key.ReplaceSecretKey(secretKey);
		return this;
	}

	/// <summary>Change the passphrase of the given component key.</summary>
	/// <param name="componentKeyIdentifier">identifier of the component key, whose passphrase shall be changed</param>
	/// <param name="passphraseProvider">provider for the old key passphrase</param>
	/// <param name="newPassphrase">new passphrase (or null)</param>
	/// <param name="useAEAD">whether to use AEAD</param>
	/// <returns>this</returns>
	/// <exception cref="OpenPgpKeyException">if the secret component of the component key is missing</exception>
	/// <exception cref="PgpException">if the key passphrase cannot be changed</exception>
	public virtual OpenPgpKeyEditor ChangePassphrase(KeyIdentifier componentKeyIdentifier, IKeyPassphraseProvider passphraseProvider, char[] newPassphrase, bool useAEAD) {
		OpenPgpKey.OpenPgpSecretKey secretKey = key.GetSecretKey(componentKeyIdentifier);
		if (secretKey == null) {
			throw new OpenPgpKeyException(key, "Secret component key " + componentKeyIdentifier + " is missing from the key.");
		}
		if (secretKey.PGPSecretKey.IsExternalKey) {
			throw new OpenPgpKeyException(key, "Secret component key " + componentKeyIdentifier + " is external. Cannot change its passphrase here.");
		}
		return ChangePassphrase(componentKeyIdentifier, passphraseProvider.GetKeyPassword(secretKey), newPassphrase, useAEAD);
	}

	/// <summary>Return the modified <see cref="OpenPgpKey"/>.</summary>
	/// <returns>modified key</returns>
	public virtual OpenPgpKey Done() {
		return key;
	}

	private OpenPgpKey GenerateOpenPGPKey(PgpPublicKey publicPrimaryKey) {
		PgpPublicKeyRing publicKeyRing = PgpPublicKeyRing.InsertPublicKey(key.PGPPublicKeyRing, publicPrimaryKey);
		PgpSecretKeyRing secretKeyRing = PgpSecretKeyRing.ReplacePublicKeys(key.PGPKeyRing, publicKeyRing);
		return new OpenPgpKey(secretKeyRing, implementation, policy);
	}

	private OpenPgpKey GenerateOpenPGPKey(PgpKeyPair subkey, PgpPublicKey publicSubKey) {
		PgpSecretKey secretSubkey = new PgpSecretKey(subkey.PrivateKey, publicSubKey, implementation.PgpDigestCalculatorProvider().Get(IHashAlgorithmTags.Sha1), false, null);
		PgpSecretKeyRing secretKeyRing = PgpSecretKeyRing.InsertSecretKey(key.PGPKeyRing, secretSubkey);
		return new OpenPgpKey(secretKeyRing, implementation, policy);
	}

	private void UpdateKey(PgpKeyPair subkey, SignatureParameters.ICallback bindingSigCallback, PgpPublicKey publicPrimaryKey, Utils.IHashedSubpacketsOperation operation) {
		SignatureParameters parameters = Utils.ApplySignatureParameters(bindingSigCallback, SignatureParameters.SubkeyBinding(policy));
		if (parameters != null) {
			PgpSignatureGenerator subKeySigGen = PrimarySignatureGenerator(parameters, operation);
			PgpPublicKey publicSubKey = Utils.InjectCertification(subkey.PublicKey, subKeySigGen, publicPrimaryKey);
			this.key = GenerateOpenPGPKey(subkey, publicSubKey);
		}
	}
}
