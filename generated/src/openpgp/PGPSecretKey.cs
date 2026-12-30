namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using BcpgObject = Org.BouncyCastle.Bcpg.BcpgObject;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using DsaSecretBcpgKey = Org.BouncyCastle.Bcpg.DsaSecretBcpgKey;
using ECSecretBcpgKey = Org.BouncyCastle.Bcpg.ECSecretBcpgKey;
using Ed25519SecretBcpgKey = Org.BouncyCastle.Bcpg.Ed25519SecretBcpgKey;
using Ed448SecretBcpgKey = Org.BouncyCastle.Bcpg.Ed448SecretBcpgKey;
using EdSecretBcpgKey = Org.BouncyCastle.Bcpg.EdSecretBcpgKey;
using ElGamalSecretBcpgKey = Org.BouncyCastle.Bcpg.ElGamalSecretBcpgKey;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using MLDsaCompositeSecretBcpgKey = Org.BouncyCastle.Bcpg.MLDsaCompositeSecretBcpgKey;
using MLKemCompositeSecretBcpgKey = Org.BouncyCastle.Bcpg.MLKemCompositeSecretBcpgKey;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using PublicSubkeyPacket = Org.BouncyCastle.Bcpg.PublicSubkeyPacket;
using RsaSecretBcpgKey = Org.BouncyCastle.Bcpg.RsaSecretBcpgKey;
using SExprParser = Org.BouncyCastle.Gpg.SExprParser;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;
using SecretSubkeyPacket = Org.BouncyCastle.Bcpg.SecretSubkeyPacket;
using SlhDsaSecretBcpgKey = Org.BouncyCastle.Bcpg.SlhDsaSecretBcpgKey;
using TrustPacket = Org.BouncyCastle.Bcpg.TrustPacket;
using UserAttributePacket = Org.BouncyCastle.Bcpg.UserAttributePacket;
using UserIdPacket = Org.BouncyCastle.Bcpg.UserIdPacket;
using X25519SecretBcpgKey = Org.BouncyCastle.Bcpg.X25519SecretBcpgKey;
using X448SecretBcpgKey = Org.BouncyCastle.Bcpg.X448SecretBcpgKey;

/*
 * general class to handle and construct  a PGP secret key object.
 */
public partial class PgpSecretKey {
	internal SecretKeyPacket secret;

	internal PgpPublicKey pub;

	public PgpSecretKey(SecretKeyPacket secret, PgpPublicKey pub) {
		this.secret = secret;
		this.pub = pub;
	}

	internal PgpSecretKey(PgpPrivateKey privKey, PgpPublicKey pubKey, IPgpDigestCalculator checksumCalculator, PbeSecretKeyEncryptor keyEncryptor) : this(privKey, pubKey, checksumCalculator, false, keyEncryptor) {
	}

	/*
	 * Construct a PGPSecretKey using the passed in private key and public key. This constructor will not add any
	 * certifications but assumes that pubKey already has what is required.
	 *
	 * @param privKey            the private key component.
	 * @param pubKey             the public key component.
	 * @param checksumCalculator a calculator for the private key checksum
	 * @param isPrimaryKey       true if the key is a primary key, false otherwise.
	 * @param keyEncryptor       an encryptor for the key if required (null otherwise).
	 * @throws PGPException if there is an issue creating the secret key packet.
	 */
	public PgpSecretKey(PgpPrivateKey privKey, PgpPublicKey pubKey, IPgpDigestCalculator checksumCalculator, bool isPrimaryKey, PbeSecretKeyEncryptor keyEncryptor) {
		this.pub = BuildPublicKey(isPrimaryKey, pubKey);
		this.secret = BuildSecretKeyPacket(isPrimaryKey, privKey, pubKey, keyEncryptor, checksumCalculator);
	}

	/*
	 * Construct a PGPSecretKey using the passed in private/public key pair and binding it to the passed in id
	 * using a generated certification of certificationLevel. The secret key checksum is calculated using the original
	 * non-digest based checksum.
	 * <p>
	 * Note: In case of a version 6 OpenPGP key, you need to manually add a direct-key self-signature on the primary
	 * key in order for it to be considered valid.
	 *
	 * @param certificationLevel         the type of certification to be added.
	 * @param keyPair                    the public/private keys to use.
	 * @param id                         the id to bind to the key.
	 * @param hashedPcks                 the hashed packets to be added to the certification.
	 * @param unhashedPcks               the unhashed packets to be added to the certification.
	 * @param certificationSignerBuilder the builder for generating the certification.
	 * @param keyEncryptor               an encryptor for the key if required (null otherwise).
	 * @throws PGPException if there is an issue creating the secret key packet or the certification.
	 */
	public PgpSecretKey(int certificationLevel, PgpKeyPair keyPair, string id, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks, IPgpContentSignerBuilder certificationSignerBuilder, PbeSecretKeyEncryptor keyEncryptor) : this(certificationLevel, keyPair, id, null, hashedPcks, unhashedPcks, certificationSignerBuilder, keyEncryptor) {
	}

	/*
	 * Construct a PGPSecretKey sub-key using the passed in private/public key pair and binding it to the primary key pair.
	 * The secret key checksum is calculated using the passed in checksum calculator.
	 *
	 * @param primaryKeyPair             the primary public/private keys for the new subkey.
	 * @param keyPair                    the public/private keys to use.
	 * @param checksumCalculator         a calculator for the private key checksum
	 * @param certificationSignerBuilder the builder for generating the certification.
	 * @param keyEncryptor               an encryptor for the key if required (null otherwise).
	 * @throws PGPException if there is an issue creating the secret key packet or the certification.
	 */
	public PgpSecretKey(PgpKeyPair primaryKeyPair, PgpKeyPair keyPair, IPgpDigestCalculator checksumCalculator, IPgpContentSignerBuilder certificationSignerBuilder, PbeSecretKeyEncryptor keyEncryptor) : this(primaryKeyPair, keyPair, checksumCalculator, null, null, certificationSignerBuilder, keyEncryptor) {
	}

	/*
	 * Construct a PGPSecretKey sub-key using the passed in private/public key pair and binding it to the primary key pair.
	 * The secret key checksum is calculated using the passed in checksum calculator.
	 *
	 * @param primaryKeyPair             the primary public/private keys for the new subkey.
	 * @param keyPair                    the public/private keys to use.
	 * @param checksumCalculator         calculator for PGP key checksums.
	 * @param hashedPcks                 the hashed packets to be added to the certification.
	 * @param unhashedPcks               the unhashed packets to be added to the certification.
	 * @param certificationSignerBuilder the builder for generating the certification.
	 * @param keyEncryptor               an encryptor for the key if required (null otherwise).
	 * @throws PGPException if there is an issue creating the secret key packet or the certification.
	 */
	public PgpSecretKey(PgpKeyPair primaryKeyPair, PgpKeyPair keyPair, IPgpDigestCalculator checksumCalculator, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks, IPgpContentSignerBuilder certificationSignerBuilder, PbeSecretKeyEncryptor keyEncryptor) {
		//
		// generate the certification
		//
		PgpSignatureGenerator sGen = new PgpSignatureGenerator(certificationSignerBuilder, primaryKeyPair.PublicKey);
		sGen.Init(PgpSignature.SubkeyBinding, primaryKeyPair.PrivateKey);
		// do some basic checking if we are a signing key.
		if (!keyPair.PublicKey.IsEncryptionKey) {
			if (hashedPcks == null) {
				PgpSignatureGenerator signatureGenerator = new PgpSignatureGenerator(certificationSignerBuilder, keyPair.PublicKey);
				signatureGenerator.Init(PgpSignature.PrimaryKeyBinding, keyPair.PrivateKey);
				PgpSignatureSubpacketGenerator subGen = new PgpSignatureSubpacketGenerator();
				try {
					subGen.AddEmbeddedSignature(false, signatureGenerator.GenerateCertification(primaryKeyPair.PublicKey, keyPair.PublicKey));
					hashedPcks = subGen.Generate();
				}
				catch (System.IO.IOException e) {
					throw new PgpException(e.Message, e);
				}
			}
			else if (!hashedPcks.HasSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EMBEDDED_SIGNATURE))) {
				throw new PgpException("signing subkey requires embedded PRIMARYKEY_BINDING signature");
			}
		}
		sGen.SetHashedSubpackets(hashedPcks);
		sGen.SetUnhashedSubpackets(unhashedPcks);
		List<PgpSignature> subSigs = new ArrayList<PgpSignature>();
		subSigs.Add(sGen.GenerateCertification(primaryKeyPair.PublicKey, keyPair.PublicKey));
		// replace the public key packet structure with a public subkey one.
		PgpPublicKey pubSubKey = new PgpPublicKey(keyPair.PublicKey, null, subSigs);
		pubSubKey.publicPk = new PublicSubkeyPacket(pubSubKey.Version, ((int)pubSubKey.Algorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(pubSubKey.CreationTime), pubSubKey.publicPk.Key);
		this.pub = pubSubKey;
		this.secret = BuildSecretKeyPacket(false, keyPair.PrivateKey, keyPair.PublicKey, keyEncryptor, checksumCalculator);
	}

	/*
	 * Construct a PGPSecretKey using the passed in private/public key pair and binding it to the passed in id
	 * using a generated certification of certificationLevel.
	 * <p>
	 * Note: In case of a version 6 OpenPGP key, you need to manually add a direct-key self-signature on the primary
	 * key in order for it to be considered valid.
	 *
	 * @param certificationLevel         the type of certification to be added.
	 * @param keyPair                    the primary public/private keys to use.
	 * @param id                         the id to bind to the key.
	 * @param checksumCalculator         a calculator for the private key checksum.
	 * @param hashedPcks                 the hashed packets to be added to the certification.
	 * @param unhashedPcks               the unhashed packets to be added to the certification.
	 * @param certificationSignerBuilder the builder for generating the certification.
	 * @param keyEncryptor               an encryptor for the key if required (null otherwise).
	 * @throws PGPException if there is an issue creating the secret key packet or the certification.
	 */
	public PgpSecretKey(int certificationLevel, PgpKeyPair keyPair, string id, IPgpDigestCalculator checksumCalculator, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks, IPgpContentSignerBuilder certificationSignerBuilder, PbeSecretKeyEncryptor keyEncryptor) : this(keyPair.PrivateKey, CertifiedPublicKey(certificationLevel, keyPair, id, hashedPcks, unhashedPcks, certificationSignerBuilder), checksumCalculator, true, keyEncryptor) {
	}

	private static PgpPublicKey BuildPublicKey(bool isPrimaryKey, PgpPublicKey pubKey) {
		PublicKeyPacket pubPacket = pubKey.publicPk;
		// make sure we can actually do what's wanted
		if (isPrimaryKey && !(pubKey.IsEncryptionKey && ((int)pubPacket.Algorithm) != IPublicKeyAlgorithmTags.RSA_GENERAL)) {
			PgpPublicKey mstKey = new PgpPublicKey(pubKey);
			mstKey.publicPk = new PublicKeyPacket(pubPacket.Version, ((int)pubPacket.Algorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(pubPacket.GetTime()), pubPacket.Key);
			return mstKey;
		}
		else {
			PgpPublicKey subKey = new PgpPublicKey(pubKey);
			subKey.publicPk = new PublicSubkeyPacket(pubPacket.Version, ((int)pubPacket.Algorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(pubPacket.GetTime()), pubPacket.Key);
			return subKey;
		}
	}

	private static SecretKeyPacket BuildSecretKeyPacket(bool isPrimaryKey, PgpPrivateKey privKey, PgpPublicKey pubKey, PbeSecretKeyEncryptor keyEncryptor, IPgpDigestCalculator checksumCalculator) {
		BcpgObject secKey = (BcpgObject)privKey.GetPrivateKeyDataPacket();
		if (secKey == null) {
			return GenerateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, ISymmetricKeyAlgorithmTags.NULL, new byte[0]);
		}
		try {
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			BcpgOutputStream pOut = new BcpgOutputStream(bOut);
			pOut.WriteObject(secKey);
			byte[] keyData = bOut.ToByteArray();
			int encAlgorithm = (keyEncryptor != null) ? keyEncryptor.GetAlgorithm() : ISymmetricKeyAlgorithmTags.NULL;
			if (encAlgorithm != ISymmetricKeyAlgorithmTags.NULL) {
				pOut.Write(Checksum(checksumCalculator, keyData, keyData.Length));
				keyData = bOut.ToByteArray();
				// include checksum
				byte[] encData = keyEncryptor.EncryptKeyData(keyData, 0, keyData.Length);
				byte[] iv = keyEncryptor.GetCipherIV();
				global::Org.BouncyCastle.Bcpg.S2k s2k = keyEncryptor.GetS2K();
				int s2kUsage;
				if (keyEncryptor.GetAeadAlgorithm() != 0) {
					s2kUsage = SecretKeyPacket.UsageAead;
					return GenerateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, encAlgorithm, keyEncryptor.GetAeadAlgorithm(), s2kUsage, s2k, iv, encData);
				}
				if (checksumCalculator != null) {
					if (checksumCalculator.GetAlgorithm() != IHashAlgorithmTags.SHA1) {
						throw new PgpException("only SHA1 supported for key checksum calculations.");
					}
					s2kUsage = SecretKeyPacket.UsageSha1;
				}
				else {
					s2kUsage = SecretKeyPacket.UsageChecksum;
				}
				return GenerateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, encAlgorithm, s2kUsage, s2k, iv, encData);
			}
			if (pubKey.Version != PublicKeyPacket.Version6) {
				// NOTE: PGPDigestCalculator forced to null for SymmetricKeyAlgorithmTag.Null
				pOut.Write(Checksum(null, keyData, keyData.Length));
				keyData = bOut.ToByteArray();
				// include checksum
			}
			return GenerateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, encAlgorithm, keyData);
		}
		catch (PgpException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("Exception encrypting key", e);
		}
	}

	private static SecretKeyPacket GenerateSecretKeyPacket(bool isPrimaryKey, PublicKeyPacket pubKey, int encAlgorithm, byte[] secKeyData) {
		if (isPrimaryKey) {
			return new SecretKeyPacket(pubKey, (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm), null, null, secKeyData);
		}
		else {
			return new SecretSubkeyPacket(pubKey, (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm), null, null, secKeyData);
		}
	}

	private static SecretKeyPacket GenerateSecretKeyPacket(bool isPrimaryKey, PublicKeyPacket pubKey, int encAlgorithm, int s2kusage, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] iv, byte[] secKeyData) {
		if (isPrimaryKey) {
			return new SecretKeyPacket(pubKey, (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm), s2kusage, s2k, iv, secKeyData);
		}
		else {
			return new SecretSubkeyPacket(pubKey, (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm), s2kusage, s2k, iv, secKeyData);
		}
	}

	private static SecretKeyPacket GenerateSecretKeyPacket(bool isPrimaryKey, PublicKeyPacket pubKey, int encAlgorithm, int aeadAlgorithm, int s2kUsage, global::Org.BouncyCastle.Bcpg.S2k s2K, byte[] iv, byte[] secKeyData) {
		if (isPrimaryKey) {
			return new SecretKeyPacket(pubKey, (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm), (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm), s2kUsage, s2K, iv, secKeyData);
		}
		else {
			return new SecretSubkeyPacket(pubKey, (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm), (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm), s2kUsage, s2K, iv, secKeyData);
		}
	}

	private static PgpPublicKey CertifiedPublicKey(int certificationLevel, PgpKeyPair keyPair, string id, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks, IPgpContentSignerBuilder certificationSignerBuilder) {
		PgpSignatureGenerator sGen;
		try {
			sGen = new PgpSignatureGenerator(certificationSignerBuilder, keyPair.PublicKey);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("creating signature generator: " + Strings.Of(e), e);
		}
		//
		// generate the certification
		//
		sGen.Init(certificationLevel, keyPair.PrivateKey);
		sGen.SetHashedSubpackets(hashedPcks);
		sGen.SetUnhashedSubpackets(unhashedPcks);
		try {
			PgpSignature certification = sGen.GenerateCertification(id, keyPair.PublicKey);
			return PgpPublicKey.AddCertification(keyPair.PublicKey, id, certification);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("exception doing certification: " + Strings.Of(e), e);
		}
	}

	/*
	 * Return true if this key has an algorithm type that makes it suitable to use for signing.
	 * <p>
	 * Note: with version 4 keys KeyFlags subpackets should also be considered when present for
	 * determining the preferred use of the key.
	 *
	 * @return true if this key algorithm is suitable for use with signing.
	 */
	public virtual bool IsSigningKey {
		get {
			return PublicKeyUtils.IsSigningAlgorithm(((int)pub.Algorithm));
		}
	}

	/*
	 * Return true if this is a primary key.
	 *
	 * @return true if a primary key.
	 */
	public virtual bool IsMasterKey {
		get {
			return pub.IsMasterKey;
		}
	}

	/*
	 * Detect if the Secret Key's Private Key is empty or not
	 *
	 * @return boolean whether the private key is empty
	 */
	public virtual bool IsPrivateKeyEmpty {
		get {
			if (IsExternalKey()) {
				return true;
			}
			byte[] secKeyData = secret.GetSecretKeyData();
			return (secKeyData == null || secKeyData.Length < 1);
		}
	}

	/*
	 * Return true if this key's private key material is held externally - typically on a hardware token -
	 * rather than in the packet, i.e. if its S2K usage is {@link SecretKeyPacket#USAGE_EXTERNAL}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">
	 *     OpenPGP External Secret Keys</a>
	 * @return true if the key is externally backed
	 */
	public virtual bool IsExternalKey() {
		return secret.S2kUsage == SecretKeyPacket.USAGE_EXTERNAL;
	}

	/*
	 * Return true if the key is marked as external and unavailable.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">
	 *     OpenPGP External Secret Keys</a>
	 * @return secret key is unavailable
	 */
	public virtual bool IsExternalKeyUnavailable() {
		return IsExternalKey() && secret.GetExternalKeyLocatorHint().Length == 0;
	}

	/*
	 * Return true if the key is marked as external and the locator strategy is set to "best effort".
	 * When the locator hint is set to "best effort", or when a consuming implementation does not understand a given
	 * locator hint, or when a given locator hint fails to point to a useful device, a consuming implementation SHOULD
	 * use a "best effort" strategy to identify an external subsystem that provides access to a secret key that matches
	 * the corresponding public key material.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">
	 *     OpenPGP External Secret Keys</a>
	 * @return secret key locator is "best effort"
	 */
	public virtual bool IsExternalKeyBestEffort() {
		return IsExternalKey() && secret.GetExternalKeyLocatorHint().Length >= 1 && secret.GetExternalKeyLocatorHint()[0] == SecretKeyPacket.EXTERNAL_KEY_BEST_EFFORT;
	}

	/*
	 * If this key is externally backed ({@link #isExternalKey()}), return its locator hint, otherwise
	 * return null. An empty hint means the key is unavailable (draft-ietf-openpgp-external-secrets-01; the
	 * earlier draft, followed by BC 1.86 and 1.87, read it as "best effort"); a non-empty hint has the hint
	 * type in its first octet, where 0 means "best effort".
	 *
	 * @see SecretKeyPacket#getExternalKeyLocatorHint()
	 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">
	 *     OpenPGP External Secret Keys</a>
	 * @return locator hint data, or null if the key is not externally backed
	 */
	public virtual byte[] GetExternalKeyLocatorHint() {
		return secret.GetExternalKeyLocatorHint();
	}

	/*
	 * return the algorithm the key is encrypted with.
	 *
	 * @return the algorithm used to encrypt the secret key.
	 */
	public virtual global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag KeyEncryptionAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(((int)secret.EncAlgorithm));
		}
	}

	/*
	 * Return the AEAD algorithm the key is encrypted with.
	 * Returns <pre>0</pre> if no AEAD is used.
	 *
	 * @return aead key encryption algorithm
	 */
	public virtual int GetAEADKeyEncryptionAlgorithm() {
		return ((int)secret.AeadAlgorithm);
	}

	/*
	 * Return the keyID of the public key associated with this key.
	 *
	 * @return the keyID associated with this key.
	 */
	public virtual long KeyId {
		get {
			return pub.KeyId;
		}
	}

	/*
	 * Return a {@link KeyIdentifier} for this key.
	 *
	 * @return identifier
	 */
	public virtual KeyIdentifier GetKeyIdentifier() {
		return this.PublicKey.GetKeyIdentifier();
	}

	/*
	 * Return the fingerprint of the public key associated with this key.
	 *
	 * @return key fingerprint.
	 */
	public virtual byte[] GetFingerprint() {
		return pub.GetFingerprint();
	}

	/*
	 * Return the S2K usage associated with this key.
	 * This value indicates, how the secret key material is protected:
	 * <ul>
	 *     <li>{@link SecretKeyPacket#USAGE_NONE}: Unprotected</li>
	 *     <li>{@link SecretKeyPacket#USAGE_CHECKSUM}: Password-protected using malleable CFB (deprecated)</li>
	 *     <li>{@link SecretKeyPacket#USAGE_SHA1}: Password-protected using CFB</li>
	 *     <li>{@link SecretKeyPacket#USAGE_AEAD}: Password-protected using AEAD (recommended)</li>
	 *     <li>{@link SecretKeyPacket#USAGE_EXTERNAL}: Externally-backed private key, e.g. hardware token</li>
	 * </ul>
	 *
	 * @return the key's S2K usage
	 */
	public virtual int S2kUsage {
		get {
			return secret.S2kUsage;
		}
	}

	/*
	 * Return the S2K used to process this key
	 *
	 * @return the key's S2K, null if one is not present.
	 */
	public virtual global::Org.BouncyCastle.Bcpg.S2k S2k {
		get {
			return secret.S2k;
		}
	}

	/*
	 * Return the public key associated with this key.
	 *
	 * @return the public key for this key.
	 */
	public virtual PgpPublicKey PublicKey {
		get {
			return pub;
		}
	}

	/*
	 * Return any userIDs associated with the key.
	 *
	 * @return an iterator of Strings.
	 */
	public virtual System.Collections.Generic.IEnumerable<System.String> UserIds {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.String, string>(Org.BouncyCastle.Sharpen.NetCollections.From(pub.GetUserIds(), (Iterator<string>)null));
		}
	}

	/*
	 * Return any user attribute vectors associated with the key.
	 *
	 * @return an iterator of PGPUserAttributeSubpacketVector.
	 */
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpUserAttributeSubpacketVector> UserAttributes {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpUserAttributeSubpacketVector, PgpUserAttributeSubpacketVector>(Org.BouncyCastle.Sharpen.NetCollections.From(pub.GetUserAttributes(), (Iterator<PgpUserAttributeSubpacketVector>)null));
		}
	}

	private byte[] ExtractKeyData(PbeSecretKeyDecryptor decryptorFactory) {
		if (IsExternalKey()) {
			throw new PgpException("Key is externally-backed and key-data cannot be extracted.");
		}
		byte[] encData = secret.GetSecretKeyData();
		if (((int)secret.EncAlgorithm) == ISymmetricKeyAlgorithmTags.NULL) {
			return encData;
		}
		try {
			byte[] key = decryptorFactory.MakeKeyFromPassPhrase(((int)secret.EncAlgorithm), secret.S2k);
			byte[] data;
			if (secret.PublicKeyPacket.Version >= PublicKeyPacket.Version4) {
				if (secret.S2kUsage == SecretKeyPacket.UsageAead) {
					// privKey := AEAD(HKDF(S2K(passphrase), info), secrets, packetprefix)
					return decryptorFactory.RecoverKeyData(((int)secret.EncAlgorithm), ((int)secret.AeadAlgorithm), key, secret.GetIV(), ((int)secret.PacketTag), secret.PublicKeyPacket.Version, secret.GetSecretKeyData(), secret.PublicKeyPacket.GetEncodedContents());
				}
				else {
					data = decryptorFactory.RecoverKeyData(((int)secret.EncAlgorithm), key, secret.GetIV(), encData, 0, encData.Length);
					bool useSHA1 = secret.S2kUsage == SecretKeyPacket.UsageSha1;
					byte[] check = Checksum(useSHA1 ? decryptorFactory.GetChecksumCalculator(IHashAlgorithmTags.SHA1) : null, data, (useSHA1) ? data.Length - 20 : data.Length - 2);
					if (!Arrays.ConstantTimeAreEqual(check.Length, check, 0, data, data.Length - check.Length)) {
						throw new PgpException("checksum mismatch in checksum of " + check.Length + " bytes");
					}
				}
			}
			else {
				data = new byte[encData.Length];
				byte[] iv = new byte[secret.GetIV().Length];
				JavaSystem.Arraycopy(secret.GetIV(), 0, iv, 0, iv.Length);
				//
				// read in the four numbers
				//
				int pos = 0;
				for (int i = 0; i != 4; i++) {
					int encLen = ((((encData[pos] & 0xff) << 8) | (encData[pos + 1] & 0xff)) + 7) / 8;
					data[pos] = encData[pos];
					data[pos + 1] = encData[pos + 1];
					if (encLen > (encData.Length - (pos + 2))) {
						throw new PgpException("out of range encLen found in encData");
					}
					byte[] tmp = decryptorFactory.RecoverKeyData(((int)secret.EncAlgorithm), key, iv, encData, pos + 2, encLen);
					JavaSystem.Arraycopy(tmp, 0, data, pos + 2, tmp.Length);
					pos += 2 + encLen;
					if (i != 3) {
						JavaSystem.Arraycopy(encData, pos - iv.Length, iv, 0, iv.Length);
					}
				}
				//
				// verify and copy checksum
				//
				data[pos] = encData[pos];
				data[pos + 1] = encData[pos + 1];
				int cs = (((sbyte)encData[pos] << 8) & 0xff00) | (encData[pos + 1] & 0xff);
				int calcCs = 0;
				for (int j = 0; j < data.Length - 2; j++) {
					calcCs += data[j] & 0xff;
				}
				calcCs &= 0xffff;
				if (calcCs != cs) {
					throw new PgpException("checksum mismatch: passphrase wrong, expected " + Integer.ToHexString(cs) + " found " + Integer.ToHexString(calcCs));
				}
			}
			return data;
		}
		catch (PgpException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("Exception decrypting key", e);
		}
	}

	/*
	 * Extract a PGPPrivate key from the SecretKey's encrypted contents.
	 *
	 * @param decryptorFactory factory to use to generate a decryptor for the passed in secretKey.
	 * @return PGPPrivateKey  the unencrypted private key.
	 * @throws PGPException on failure.
	 */
	public virtual PgpKeyPair ExtractKeyPair(PbeSecretKeyDecryptor decryptorFactory) {
		return new PgpKeyPair(this.PublicKey, this.ExtractPrivateKeyWith(decryptorFactory));
	}

	/*
	 * Extract a PGPPrivate key from the SecretKey's encrypted contents.
	 * <p>
	 * Unless the key is AEAD protected (S2K usage 253), which authenticates the public key, the
	 * decrypted secret is checked against the public key stored with it, as nothing else stops a
	 * modified public key being used with the secret (RFC 9580 sec. 13.7).
	 * </p>
	 *
	 * @param decryptorFactory factory to use to generate a decryptor for the passed in secretKey.
	 * @return PGPPrivateKey  the unencrypted private key.
	 * @throws PGPException on failure, including a secret key that does not match its public key.
	 */
	public virtual PgpPrivateKey ExtractPrivateKeyWith(PbeSecretKeyDecryptor decryptorFactory) {
		PgpPrivateKey privKey = DoExtractPrivateKey(decryptorFactory);
		if (privKey != null && secret.S2kUsage != SecretKeyPacket.UsageAead) {
			SecretKeyConsistency.Check(privKey.PublicKeyPacket, privKey.GetPrivateKeyDataPacket());
		}
		return privKey;
	}

	private PgpPrivateKey DoExtractPrivateKey(PbeSecretKeyDecryptor decryptorFactory) {
		if (IsPrivateKeyEmpty) {
			return null;
		}
		return ParsePrivateKey(ExtractKeyData(decryptorFactory));
	}

	private PgpPrivateKey ParsePrivateKey(byte[] data) {
		PublicKeyPacket pubPk = secret.PublicKeyPacket;
		try {
			BcpgInputStream @in = new BcpgInputStream(new ByteArrayInputStream(data));
			switch (((int)pubPk.Algorithm)) {
			case IPublicKeyAlgorithmTags.RSA_ENCRYPT:
			case IPublicKeyAlgorithmTags.RSA_GENERAL:
			case IPublicKeyAlgorithmTags.RSA_SIGN:
				RsaSecretBcpgKey rsaPriv = new RsaSecretBcpgKey(@in);
				return new PgpPrivateKey(this.KeyId, pubPk, rsaPriv);
			case IPublicKeyAlgorithmTags.DSA:
				DsaSecretBcpgKey dsaPriv = new DsaSecretBcpgKey(@in);
				return new PgpPrivateKey(this.KeyId, pubPk, dsaPriv);
			case IPublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
			case IPublicKeyAlgorithmTags.ELGAMAL_GENERAL:
				ElGamalSecretBcpgKey elPriv = new ElGamalSecretBcpgKey(@in);
				return new PgpPrivateKey(this.KeyId, pubPk, elPriv);
			case IPublicKeyAlgorithmTags.ECDH:
			case IPublicKeyAlgorithmTags.ECDSA:
				ECSecretBcpgKey ecPriv = new ECSecretBcpgKey(@in);
				return new PgpPrivateKey(this.KeyId, pubPk, ecPriv);
			case IPublicKeyAlgorithmTags.X25519:
				return new PgpPrivateKey(this.KeyId, pubPk, new X25519SecretBcpgKey(@in));
			case IPublicKeyAlgorithmTags.X448:
				return new PgpPrivateKey(this.KeyId, pubPk, new X448SecretBcpgKey(@in));
			case IPublicKeyAlgorithmTags.EDDSA_LEGACY:
				return new PgpPrivateKey(this.KeyId, pubPk, new EdSecretBcpgKey(@in));
			case IPublicKeyAlgorithmTags.Ed25519:
				return new PgpPrivateKey(this.KeyId, pubPk, new Ed25519SecretBcpgKey(@in));
			case IPublicKeyAlgorithmTags.Ed448:
				return new PgpPrivateKey(this.KeyId, pubPk, new Ed448SecretBcpgKey(@in));
			case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
				return new PgpPrivateKey(this.KeyId, pubPk, new MLDsaCompositeSecretBcpgKey(((int)pubPk.Algorithm), @in));
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
				return new PgpPrivateKey(this.KeyId, pubPk, new SlhDsaSecretBcpgKey(((int)pubPk.Algorithm), @in));
			case IPublicKeyAlgorithmTags.MLKEM768_X25519:
			case IPublicKeyAlgorithmTags.MLKEM1024_X448:
				return new PgpPrivateKey(this.KeyId, pubPk, new MLKemCompositeSecretBcpgKey(((int)pubPk.Algorithm), @in));
			default:
				throw new PgpException("unknown public key algorithm encountered");
			}
		}
		catch (PgpException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("Exception constructing key", e);
		}
	}

	private static byte[] Checksum(IPgpDigestCalculator digCalc, byte[] bytes, int length) {
		if (digCalc != null) {
			OutputStream dOut = digCalc.GetOutputStream();
			try {
				dOut.Write(bytes, 0, length);
				dOut.Close();
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new PgpException("checksum digest calculation failed: " + e.Message, e);
			}
			return digCalc.GetDigest();
		}
		else {
			int checksum = 0;
			for (int i = 0; i != length; i++) {
				checksum += bytes[i] & 0xff;
			}
			byte[] check = new byte[2];
			check[0] = (byte)(checksum >> 8);
			check[1] = (byte)checksum;
			return check;
		}
	}

	public virtual byte[] GetEncoded() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		this.Encode(bOut);
		return bOut.ToByteArray();
	}

	public virtual void Encode(System.IO.Stream outStream) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		BcpgOutputStream @out = BcpgOutputStream.Wrap(outStream_);
		@out.WritePacket(secret);
		if (pub.trustPk != null) {
			@out.WritePacket(pub.trustPk);
		}
		if (pub.subSigs == null) {
			Utilities.EncodePgpSignatures(@out, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature>(pub.keySigs), false);
			for (int i = 0; i != pub.ids.Size(); i++) {
				if (pub.ids.Get(i) is UserIdPacket) {
					UserIdPacket id = (UserIdPacket)pub.ids.Get(i);
					@out.WritePacket(id);
				}
				else {
					PgpUserAttributeSubpacketVector v = (PgpUserAttributeSubpacketVector)pub.ids.Get(i);
					@out.WritePacket(new UserAttributePacket(v.ToSubpacketArray()));
				}
				if (pub.idTrusts.Get(i) != null) {
					@out.WritePacket((TrustPacket)pub.idTrusts.Get(i));
				}
				List<PgpSignature> sigs = (List<PgpSignature>)pub.idSigs.Get(i);
				Utilities.EncodePgpSignatures(@out, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature>(sigs), false);
			}
		}
		else {
			Utilities.EncodePgpSignatures(@out, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature>(pub.subSigs), false);
		}
		// For clarity; really only required if using partial body lengths
		@out.Finish();
	}

	/*
	 * Return a copy of the passed in secret key, encrypted using a new
	 * password and the passed in algorithm.
	 *
	 * @param key             the PGPSecretKey to be copied.
	 * @param oldKeyDecryptor the current decryptor based on the current password for key.
	 * @param newKeyEncryptor a new encryptor based on a new password for encrypting the secret key material.
	 */
	public static PgpSecretKey CopyWithNewPassword(PgpSecretKey key, PbeSecretKeyDecryptor oldKeyDecryptor, PbeSecretKeyEncryptor newKeyEncryptor) {
		return CopyWithNewPassword(key, oldKeyDecryptor, newKeyEncryptor, null);
	}

	/*
	 * Return a copy of the passed in secret key, encrypted using a new
	 * password and the passed in algorithm.
	 *
	 * @param key                the PGPSecretKey to be copied.
	 * @param oldKeyDecryptor    the current decryptor based on the current password for key.
	 * @param newKeyEncryptor    a new encryptor based on a new password for encrypting the secret key material.
	 * @param checksumCalculator digest based checksum calculator for private key data.
	 */
	public static PgpSecretKey CopyWithNewPassword(PgpSecretKey key, PbeSecretKeyDecryptor oldKeyDecryptor, PbeSecretKeyEncryptor newKeyEncryptor, IPgpDigestCalculator checksumCalculator) {
		if (key.IsPrivateKeyEmpty) {
			throw new PgpException("no private key in this SecretKey - public key present only.");
		}
		byte[] rawKeyData = key.ExtractKeyData(oldKeyDecryptor);
		int s2kUsage = key.secret.S2kUsage;
		// the new protection may authenticate the public key, so it must be the secret's own
		if (s2kUsage != SecretKeyPacket.UsageAead && SecretKeyConsistency.IsChecked((global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(((int)key.PublicKey.Algorithm)))) {
			PgpPrivateKey privKey = key.ParsePrivateKey(rawKeyData);
			SecretKeyConsistency.Check(privKey.PublicKeyPacket, privKey.GetPrivateKeyDataPacket());
		}
		byte[] iv = null;
		global::Org.BouncyCastle.Bcpg.S2k s2k = null;
		byte[] keyData;
		int newEncAlgorithm = ISymmetricKeyAlgorithmTags.NULL;
		if (newKeyEncryptor == null || (newKeyEncryptor.GetAlgorithm() == ISymmetricKeyAlgorithmTags.NULL && !(newKeyEncryptor is GnuDivertToCardSecretKeyEncryptor))) {
			s2kUsage = SecretKeyPacket.UsageNone;
			if (key.secret.S2kUsage == SecretKeyPacket.UsageSha1) {
				keyData = new byte[rawKeyData.Length - 18];
				JavaSystem.Arraycopy(rawKeyData, 0, keyData, 0, keyData.Length - 2);
				byte[] check = Checksum(null, keyData, keyData.Length - 2);
				keyData[keyData.Length - 2] = check[0];
				keyData[keyData.Length - 1] = check[1];
			}
			else {
				keyData = rawKeyData;
			}
		}
		else {
			if (key.secret.PublicKeyPacket.Version < 4) {
				if (s2kUsage == SecretKeyPacket.UsageNone) {
					s2kUsage = SecretKeyPacket.UsageChecksum;
				}
				// Version 2 or 3 - RSA Keys only
				byte[] encKey = newKeyEncryptor.GetKey();
				keyData = new byte[rawKeyData.Length];
				if (newKeyEncryptor.GetHashAlgorithm() != IHashAlgorithmTags.MD5) {
					throw new PgpException("MD5 Digest Calculator required for version 3 key encryptor.");
				}
				//
				// process 4 numbers
				//
				int pos = 0;
				for (int i = 0; i != 4; i++) {
					int encLen = ((((rawKeyData[pos] & 0xff) << 8) | (rawKeyData[pos + 1] & 0xff)) + 7) / 8;
					keyData[pos] = rawKeyData[pos];
					keyData[pos + 1] = rawKeyData[pos + 1];
					if (encLen > (rawKeyData.Length - (pos + 2))) {
						throw new PgpException("out of range encLen found in rawKeyData");
					}
					byte[] tmp;
					if (i == 0) {
						tmp = newKeyEncryptor.EncryptKeyData(encKey, rawKeyData, pos + 2, encLen);
						iv = newKeyEncryptor.GetCipherIV();
					}
					else {
						byte[] tmpIv = new byte[iv.Length];
						JavaSystem.Arraycopy(keyData, pos - iv.Length, tmpIv, 0, tmpIv.Length);
						tmp = newKeyEncryptor.EncryptKeyData(encKey, tmpIv, rawKeyData, pos + 2, encLen);
					}
					JavaSystem.Arraycopy(tmp, 0, keyData, pos + 2, tmp.Length);
					pos += 2 + encLen;
				}
				//
				// copy in checksum.
				//
				keyData[pos] = rawKeyData[pos];
				keyData[pos + 1] = rawKeyData[pos + 1];
			}
			else {
				if (s2kUsage == SecretKeyPacket.UsageNone) {
					if (checksumCalculator != null) {
						if (checksumCalculator.GetAlgorithm() != IHashAlgorithmTags.SHA1) {
							throw new System.ArgumentException("only SHA-1 supported for checksums");
						}
						s2kUsage = SecretKeyPacket.UsageSha1;
						byte[] check = Checksum(checksumCalculator, rawKeyData, rawKeyData.Length);
						rawKeyData = Arrays.Concatenate(rawKeyData, check);
					}
					else {
						s2kUsage = SecretKeyPacket.UsageChecksum;
					}
				}
				keyData = newKeyEncryptor.EncryptKeyData(rawKeyData, 0, rawKeyData.Length);
				iv = newKeyEncryptor.GetCipherIV();
			}
			s2k = newKeyEncryptor.GetS2K();
			newEncAlgorithm = newKeyEncryptor.GetAlgorithm();
		}
		SecretKeyPacket secret;
		if (newKeyEncryptor != null && newKeyEncryptor.GetAeadAlgorithm() > 0) {
			s2kUsage = SecretKeyPacket.UsageAead;
			secret = GenerateSecretKeyPacket(!(key.secret is SecretSubkeyPacket), key.secret.PublicKeyPacket, newEncAlgorithm, newKeyEncryptor.GetAeadAlgorithm(), s2kUsage, s2k, iv, keyData);
		}
		else {
			secret = GenerateSecretKeyPacket(!(key.secret is SecretSubkeyPacket), key.secret.PublicKeyPacket, newEncAlgorithm, s2kUsage, s2k, iv, keyData);
		}
		return new PgpSecretKey(secret, key.pub);
	}

	/*
	 * Replace the passed the public key on the passed in secret key.
	 *
	 * @param secretKey secret key to change
	 * @param publicKey new public key.
	 * @return a new secret key.
	 * @throws IllegalArgumentException if keyIDs do not match.
	 */
	public static PgpSecretKey ReplacePublicKey(PgpSecretKey secretKey, PgpPublicKey publicKey) {
		if (publicKey.KeyId != secretKey.KeyId) {
			throw new System.ArgumentException("keyIDs do not match");
		}
		return new PgpSecretKey(secretKey.secret, publicKey);
	}

	/*
	 * Parse a secret key from one of the GPG S expression keys associating it with the passed in public key.
	 *
	 * @return a secret key object.
	 * @deprecated use org.bouncycastle.gpg.SExprParser - it will also allow you to verify the protection checksum if it is available.
	 */
	public static PgpSecretKey ParseSecretKeyFromSExpr(InputStream inputStream, IPbeProtectionRemoverFactory keyProtectionRemoverFactory, PgpPublicKey pubKey) {
		return (new SExprParser(null)).ParseSecretKey(inputStream, keyProtectionRemoverFactory, pubKey);
	}

	/*
	 * Parse a secret key from one of the GPG S expression keys.
	 *
	 * @return a secret key object.
	 * @deprecated use org.bouncycastle.gpg.SExprParser - it will also allow you to verify the protection checksum if it is available.
	 */
	public static PgpSecretKey ParseSecretKeyFromSExpr(InputStream inputStream, IPbeProtectionRemoverFactory keyProtectionRemoverFactory, IKeyFingerPrintCalculator fingerPrintCalculator) {
		return (new SExprParser(null)).ParseSecretKey(inputStream, keyProtectionRemoverFactory, fingerPrintCalculator);
	}
}
