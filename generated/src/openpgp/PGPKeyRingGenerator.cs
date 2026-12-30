namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using ECPublicBcpgKey = Org.BouncyCastle.Bcpg.ECPublicBcpgKey;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using PublicSubkeyPacket = Org.BouncyCastle.Bcpg.PublicSubkeyPacket;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Generator for a PGP primary and subkey ring. This class will generate
 * both the secret and public key rings
 */
public partial class PgpKeyRingGenerator {
	private readonly List<PgpSecretKey> keys = new ArrayList<PgpSecretKey>();

	private readonly PbeSecretKeyEncryptor keyEncryptor;

	private readonly IPgpDigestCalculator checksumCalculator;

	private readonly PgpKeyPair primaryKey;

	private readonly PgpSignatureSubpacketVector hashedPcks;

	private readonly PgpSignatureSubpacketVector unhashedPcks;

	private readonly IPgpContentSignerBuilder keySignerBuilder;

	/*
	 * Create a new key ring generator.
	 *
	 * @param certificationLevel certification level for user-ids
	 * @param primaryKey         primary key
	 * @param id                 id to associate with the key.
	 * @param checksumCalculator key checksum calculator
	 * @param hashedPcks         hashed signature subpackets
	 * @param unhashedPcks       unhashed signature subpackets
	 * @param keySignerBuilder   builder for key certifications - will be initialised with primary secret key.
	 * @param keyEncryptor       encryptor for secret subkeys.
	 * @throws PGPException error during signature generation
	 */
	public PgpKeyRingGenerator(int certificationLevel, PgpKeyPair primaryKey, string id, IPgpDigestCalculator checksumCalculator, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks, IPgpContentSignerBuilder keySignerBuilder, PbeSecretKeyEncryptor keyEncryptor) {
		this.primaryKey = SanitizeKeyPair(primaryKey);
		this.keyEncryptor = keyEncryptor;
		this.checksumCalculator = checksumCalculator;
		this.keySignerBuilder = keySignerBuilder;
		this.hashedPcks = hashedPcks;
		this.unhashedPcks = unhashedPcks;
		keys.Add(new PgpSecretKey(certificationLevel, primaryKey, id, checksumCalculator, hashedPcks, unhashedPcks, keySignerBuilder, keyEncryptor));
	}

	/*
	 * Create a new key ring generator without a user-id, but instead with a primary key carrying a direct-key signature.
	 *
	 * @param primaryKey         primary key
	 * @param checksumCalculator checksum calculator
	 * @param hashedPcks         hashed signature subpackets
	 * @param unhashedPcks       unhashed signature subpackets
	 * @param keySignerBuilder   signer builder
	 * @param keyEncryptor       key encryptor
	 * @throws PGPException error during signature generation
	 */
	public PgpKeyRingGenerator(PgpKeyPair primaryKey, IPgpDigestCalculator checksumCalculator, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks, IPgpContentSignerBuilder keySignerBuilder, PbeSecretKeyEncryptor keyEncryptor) {
		this.primaryKey = SanitizeKeyPair(primaryKey);
		this.keyEncryptor = keyEncryptor;
		this.checksumCalculator = checksumCalculator;
		this.keySignerBuilder = keySignerBuilder;
		this.hashedPcks = hashedPcks;
		this.unhashedPcks = unhashedPcks;
		PgpSignatureGenerator sigGen;
		try {
			sigGen = new PgpSignatureGenerator(keySignerBuilder, primaryKey.PublicKey);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("creating signature generator: " + Strings.Of(e), e);
		}
		// Keyring without user-id needs direct key sig
		sigGen.Init(PgpSignature.DirectKey, primaryKey.PrivateKey);
		sigGen.SetHashedSubpackets(hashedPcks);
		sigGen.SetUnhashedSubpackets(unhashedPcks);
		PgpSecretKey secretKey = new PgpSecretKey(primaryKey.PrivateKey, primaryKey.PublicKey, checksumCalculator, true, keyEncryptor);
		PgpPublicKey publicKey = secretKey.PublicKey;
		try {
			PgpSignature certification = sigGen.GenerateCertification(primaryKey.PublicKey);
			publicKey = PgpPublicKey.AddCertification(publicKey, certification);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("exception doing direct-key signature: " + Strings.Of(e), e);
		}
		secretKey = PgpSecretKey.ReplacePublicKey(secretKey, publicKey);
		keys.Add(secretKey);
	}

	/*
	 * Create a new key ring generator based on an original secret key ring. The default hashed/unhashed sub-packets
	 * for subkey signatures will be inherited from the first signature on the primary key (other than CREATION-TIME
	 * which will be ignored).
	 *
	 * @param originalSecretRing the secret key ring we want to add a subkeyto,
	 * @param secretKeyDecryptor a decryptor for the signing primary key.
	 * @param checksumCalculator key checksum calculator
	 * @param keySignerBuilder   builder for key certifications - will be initialised with primary secret key.
	 * @param keyEncryptor       encryptor for secret subkeys.
	 * @throws PGPException error during signature generation
	 */
	public PgpKeyRingGenerator(PgpSecretKeyRing originalSecretRing, PbeSecretKeyDecryptor secretKeyDecryptor, IPgpDigestCalculator checksumCalculator, IPgpContentSignerBuilder keySignerBuilder, PbeSecretKeyEncryptor keyEncryptor) {
		this.primaryKey = SanitizeKeyPair(new PgpKeyPair(originalSecretRing.GetPublicKey(), originalSecretRing.GetSecretKey().ExtractPrivateKeyWith(secretKeyDecryptor)));
		this.keyEncryptor = keyEncryptor;
		this.checksumCalculator = checksumCalculator;
		this.keySignerBuilder = keySignerBuilder;
		PgpSignature certSig = (PgpSignature)Org.BouncyCastle.Sharpen.NetCollections.From(originalSecretRing.GetPublicKey().GetSignatures(), (Iterator<PgpSignature>)null).Next();
		List<object> hashedVec = new ArrayList<object>();
		PgpSignatureSubpacketVector existing = certSig.GetHashedSubPackets();
		for (int i = 0; i != existing.Count; i++) {
			if (existing.packets[i].GetType() == ISignatureSubpacketTags.CREATION_TIME) {
				continue;
			}
			hashedVec.Add(existing.packets[i]);
		}
		this.hashedPcks = new PgpSignatureSubpacketVector((SignatureSubpacket[])hashedVec.ToArray(new SignatureSubpacket[hashedVec.Size()]));
		this.unhashedPcks = certSig.GetUnhashedSubPackets();
		keys.AddAll(originalSecretRing.keys);
	}

	private PgpKeyPair SanitizeKeyPair(PgpKeyPair keyPair) {
		PgpPublicKey pubKey = keyPair.PublicKey;
		if (pubKey.Version == PublicKeyPacket.Version6) {
			if (((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.ELGAMAL_ENCRYPT || ((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.ELGAMAL_GENERAL) {
				// https://www.rfc-editor.org/rfc/rfc9580.html#name-elgamal
				throw new PgpException("An implementation MUST NOT generate v6 ElGamal keys");
			}
			if (((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.RSA_GENERAL) {
				// https://www.rfc-editor.org/rfc/rfc9580.html#name-rsa
				if (pubKey.BitStrength < 3072) {
					throw new PgpException("An implementation MUST NOT generate v6 RSA keys of a size less than 3072 bits.");
				}
			}
			if (((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.RSA_ENCRYPT || ((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.RSA_SIGN) {
				throw new PgpException("An implementation MUST NOT generate v6 RSA keys of type RSA_ENCRYPT/RSA_SIGN");
			}
			if (((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.DSA) {
				// https://www.rfc-editor.org/rfc/rfc9580.html#name-dsa
				throw new PgpException("An implementation MUST NOT generate v6 DSA keys.");
			}
			if (((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.EDDSA_LEGACY) {
				throw new PgpException("An implementation MUST NOT generate v6 EDDSA_LEGACY keys.");
			}
			if (((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.ECDH) {
				ECPublicBcpgKey ecKey = (ECPublicBcpgKey)pubKey.publicPk.Key;
				if (ecKey.CurveOid.Equals(CryptlibObjectIdentifiers.curvey25519)) {
					throw new PgpException("An implementation MUST NOT generate v6 ECDH keys over Curve25519Legacy.");
				}
			}
			if (((int)pubKey.Algorithm) == IPublicKeyAlgorithmTags.DIFFIE_HELLMAN) {
				throw new PgpException("An implementation MUST NOT generate v6 Diffie-Hellman keys.");
			}
		}
		return keyPair;
	}

	/*
	 * Add a sub key to the key ring to be generated with default certification and inheriting
	 * the hashed/unhashed packets of the primary key.
	 *
	 * @param keyPair the key pair to add.
	 * @throws PGPException error during signature generation
	 */
	public virtual void AddSubKey(PgpKeyPair keyPair) {
		AddSubKey(SanitizeKeyPair(keyPair), hashedPcks, unhashedPcks);
	}

	/*
	 * Add a sub key to the key ring to be generated with default certification and inheriting
	 * the hashed/unhashed packets of the primary key.  If bindingSignerBldr is not null it will be used to add a Primary Key Binding
	 * signature (type 0x19) into the hashedPcks for the key (required for signing subkeys).
	 *
	 * @param keyPair           the key pair to add.
	 * @param bindingSignerBldr provide a signing builder to create the Primary Key signature.
	 * @throws PGPException error during signature generation
	 */
	public virtual void AddSubKey(PgpKeyPair keyPair, IPgpContentSignerBuilder bindingSignerBldr) {
		AddSubKey(SanitizeKeyPair(keyPair), hashedPcks, unhashedPcks, bindingSignerBldr);
	}

	/*
	 * Add a subkey with specific hashed and unhashed packets associated with it and default
	 * certification.
	 *
	 * @param keyPair      public/private key pair.
	 * @param hashedPcks   hashed packet values to be included in certification.
	 * @param unhashedPcks unhashed packets values to be included in certification.
	 * @throws PGPException error during signature generation
	 */
	public virtual void AddSubKey(PgpKeyPair keyPair, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks) {
		AddSubKey(SanitizeKeyPair(keyPair), hashedPcks, unhashedPcks, null);
	}

	/*
	 * Add a subkey with specific hashed and unhashed packets associated with it and default
	 * certification. If bindingSignerBldr is not null it will be used to add a Primary Key Binding
	 * signature (type 0x19) into the hashedPcks for the key (required for signing subkeys).
	 *
	 * @param keyPair           public/private key pair.
	 * @param hashedPcks        hashed packet values to be included in certification.
	 * @param unhashedPcks      unhashed packets values to be included in certification.
	 * @param bindingSignerBldr provide a signing builder to create the Primary Key signature.
	 * @throws PGPException error during signature generation
	 */
	public virtual void AddSubKey(PgpKeyPair keyPair, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks, IPgpContentSignerBuilder bindingSignerBldr) {
		SanitizeKeyPair(keyPair);
		try {
			//
			// generate the certification
			//
			PgpSignatureGenerator sGen = new PgpSignatureGenerator(keySignerBuilder, primaryKey.PublicKey);
			sGen.Init(PgpSignature.SubkeyBinding, primaryKey.PrivateKey);
			if (bindingSignerBldr != null) {
				// add primary key binding
				PgpSignatureGenerator pGen = new PgpSignatureGenerator(bindingSignerBldr, keyPair.PublicKey);
				pGen.Init(PgpSignature.PrimaryKeyBinding, keyPair.PrivateKey);
				PgpSignatureSubpacketGenerator spGen = new PgpSignatureSubpacketGenerator(hashedPcks);
				spGen.AddEmbeddedSignature(false, pGen.GenerateCertification(primaryKey.PublicKey, keyPair.PublicKey));
				sGen.SetHashedSubpackets(spGen.Generate());
			}
			else {
				sGen.SetHashedSubpackets(hashedPcks);
			}
			sGen.SetUnhashedSubpackets(unhashedPcks);
			List<PgpSignature> subSigs = new ArrayList<PgpSignature>();
			subSigs.Add(sGen.GenerateCertification(primaryKey.PublicKey, keyPair.PublicKey));
			// replace the public key packet structure with a public subkey one.
			PgpPublicKey pubSubKey = new PgpPublicKey(keyPair.PublicKey, null, subSigs);
			pubSubKey.publicPk = new PublicSubkeyPacket(pubSubKey.Version, ((int)pubSubKey.Algorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(pubSubKey.CreationTime), pubSubKey.publicPk.Key);
			keys.Add(new PgpSecretKey(keyPair.PrivateKey, pubSubKey, checksumCalculator, keyEncryptor));
		}
		catch (PgpException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("exception adding subkey: ", e);
		}
	}

	/*
	 * Return the secret key ring.
	 *
	 * @return a secret key ring.
	 */
	public virtual PgpSecretKeyRing GenerateSecretKeyRing() {
		return new PgpSecretKeyRing(keys);
	}

	/*
	 * Return the public key ring that corresponds to the secret key ring.
	 *
	 * @return a public key ring.
	 */
	public virtual PgpPublicKeyRing GeneratePublicKeyRing() {
		Iterator<object> it = keys.Iterator();
		List<PgpPublicKey> pubKeys = new ArrayList<PgpPublicKey>();
		pubKeys.Add(((PgpSecretKey)it.Next()).PublicKey);
		while (it.HasNext()) {
			pubKeys.Add(((PgpSecretKey)it.Next()).PublicKey);
		}
		return new PgpPublicKeyRing(pubKeys);
	}
}
