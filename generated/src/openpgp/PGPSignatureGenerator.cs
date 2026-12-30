namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using HashUtilities = Org.BouncyCastle.Bcpg.HashUtilities;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using IssuerFingerprint = Org.BouncyCastle.Bcpg.Sig.IssuerFingerprint;
using IssuerKeyId = Org.BouncyCastle.Bcpg.Sig.IssuerKeyId;
using MPInteger = Org.BouncyCastle.Bcpg.MPInteger;
using OnePassSignaturePacket = Org.BouncyCastle.Bcpg.OnePassSignaturePacket;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using SignatureCreationTime = Org.BouncyCastle.Bcpg.Sig.SignatureCreationTime;
using SignaturePacket = Org.BouncyCastle.Bcpg.SignaturePacket;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Generator for PGP Signatures.
 */
public partial class PgpSignatureGenerator : PgpDefaultSignatureGenerator {
	private SignatureSubpacket[] unhashed = new SignatureSubpacket[0];

	private SignatureSubpacket[] hashed = new SignatureSubpacket[0];

	private IPgpContentSignerBuilder contentSignerBuilder;

	private IPgpContentSigner contentSigner;

	//private int providedKeyAlgorithm = -1;
	private int providedKeyAlgorithm = -1;

	private PgpPublicKey signingPubKey;

	private byte[] salt;

	/*
	 * Create a version 4 signature generator built on the passed in contentSignerBuilder.
	 *
	 * @param contentSignerBuilder builder to produce PGPContentSigner objects for generating signatures.
	 * @deprecated use {@link #PGPSignatureGenerator(PGPContentSignerBuilder, PGPPublicKey)} instead.
	 */
	public PgpSignatureGenerator(IPgpContentSignerBuilder contentSignerBuilder) : this(contentSignerBuilder, SignaturePacket.Version4) {
	}

	/*
	 * Create a signature generator built on the passed in contentSignerBuilder.
	 *
	 * @param contentSignerBuilder builder to produce PGPContentSigner objects for generating signatures.
	 * @param version signature version
	 */
	internal PgpSignatureGenerator(IPgpContentSignerBuilder contentSignerBuilder, int version) : base(version) {
		this.contentSignerBuilder = contentSignerBuilder;
	}

	/*
	 * Create a signature generator built on the passed in contentSignerBuilder.
	 * The produces signature version will match the version of the passed in signing key.
	 *
	 * @param contentSignerBuilder builder to produce PGPContentSigner objects for generating signatures
	 * @param signingKey signing key
	 */
	public PgpSignatureGenerator(IPgpContentSignerBuilder contentSignerBuilder, PgpPublicKey signingKey) : this(contentSignerBuilder, signingKey, signingKey.Version) {
	}

	public PgpSignatureGenerator(IPgpContentSignerBuilder contentSignerBuilder, PgpPublicKey signingKey, int signatureVersion) : this(contentSignerBuilder, signatureVersion) {
		this.signingPubKey = signingKey;
		if (signingKey != null && signingKey.Version == PublicKeyPacket.Version6 && signatureVersion != SignaturePacket.Version6) {
			throw new System.ArgumentException("Version 6 keys MUST only generate version 6 signatures.");
		}
	}

	/*
	 * Initialize the generator for signing.
	 *
	 * @param signatureType type of signature
	 * @param key private signing key
	 * @throws PGPException
	 */
	public virtual void Init(int signatureType, PgpPrivateKey key) {
		if (signatureType == 0xFF) {
			throw new PgpException("Illegal signature type 0xFF provided.");
		}
		if (contentSignerBuilder is IPgpExternalContentSignerBuilder) {
			contentSigner = ((IPgpExternalContentSignerBuilder)contentSignerBuilder).Build(signatureType);
		}
		else if (key != null) {
			contentSigner = contentSignerBuilder.Build(signatureType, key);
		}
		else {
			throw new PgpException("Missing private key.");
		}
		if (PublicKeyUtils.IsPQCAlgorithm(contentSigner.GetKeyAlgorithm()) && version != SignaturePacket.Version6) {
			// RFC 9980 sec. 5.3.1 and 6.2.1: the PQ(/T) signature algorithms MUST be used only with v6 signatures
			throw new PgpException("public key algorithm " + contentSigner.GetKeyAlgorithm() + " MUST only be used with version 6 signatures (RFC 9980), not version " + version);
		}
		sigOut = contentSigner.GetOutputStream();
		sigType = contentSigner.GetType();
		ResetTextState();
		if (providedKeyAlgorithm >= 0 && providedKeyAlgorithm != contentSigner.GetKeyAlgorithm()) {
			throw new PgpException("key algorithm mismatch");
		}
		if (key != null && key.PublicKeyPacket.Version != version) {
			throw new PgpException("Key version mismatch.");
		}
		if (version == SignaturePacket.Version6) {
			int saltSize = HashUtilities.GetV6SignatureSaltSizeInBytes((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(contentSigner.GetHashAlgorithm()));
			salt = new byte[saltSize];
			CryptoServicesRegistrar.GetSecureRandom().NextBytes(salt);
			try {
				sigOut.Write(salt);
			}
			catch (System.IO.IOException e) {
				throw new PgpException("Cannot update signature with salt.");
			}
		}
		else {
			salt = null;
		}
	}

	/*
	 * Set the hashed signature subpackets.
	 * Hashed signature subpackets are covered by the signature.
	 * @param hashedPcks hashed signature subpackets
	 */
	public virtual void SetHashedSubpackets(PgpSignatureSubpacketVector hashedPcks) {
		if (hashedPcks == null) {
			hashed = new SignatureSubpacket[0];
			return;
		}
		hashed = hashedPcks.ToSubpacketArray();
	}

	/*
	 * Set the unhashed signature subpackets.
	 * Unhashed signature subpackets are not covered by the signature.
	 * @param unhashedPcks unhashed signature subpackets
	 */
	public virtual void SetUnhashedSubpackets(PgpSignatureSubpacketVector unhashedPcks) {
		if (unhashedPcks == null) {
			unhashed = new SignatureSubpacket[0];
			return;
		}
		unhashed = unhashedPcks.ToSubpacketArray();
	}

	/*
	 * Return the one pass header associated with the current signature.
	 *
	 * @param isNested true if the signature is nested, false otherwise.
	 * @return PGPOnePassSignature
	 * @throws PGPException
	 */
	public virtual PgpOnePassSignature GenerateOnePassVersion(bool isNested) {
		if (version == SignaturePacket.Version6) {
			return new PgpOnePassSignature(V6OPSPacket(isNested));
		}
		else {
			return new PgpOnePassSignature(V3OPSPacket(isNested));
		}
	}

	private OnePassSignaturePacket V3OPSPacket(bool isNested) {
		return new OnePassSignaturePacket(sigType, (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(contentSigner.GetHashAlgorithm()), (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(contentSigner.GetKeyAlgorithm()), contentSigner.GetKeyID(), isNested);
	}

	private OnePassSignaturePacket V6OPSPacket(bool isNested) {
		return new OnePassSignaturePacket(sigType, contentSigner.GetHashAlgorithm(), contentSigner.GetKeyAlgorithm(), salt, signingPubKey.GetFingerprint(), isNested);
	}

	/*
	 * Return a signature object containing the current signature state.
	 *
	 * @return PGPSignature
	 * @throws PGPException
	 */
	public virtual PgpSignature Generate() {
		PrepareSignatureSubpackets();
		ByteArrayOutputStream sOut = new ByteArrayOutputStream();
		try {
			// hash the "header"
			sOut.Write((sbyte)((byte)version));
			sOut.Write((sbyte)((byte)sigType));
			sOut.Write((sbyte)((byte)contentSigner.GetKeyAlgorithm()));
			sOut.Write((sbyte)((byte)contentSigner.GetHashAlgorithm()));
			// hash signature subpackets
			ByteArrayOutputStream hOut = new ByteArrayOutputStream();
			for (int i = 0; i != hashed.Length; i++) {
				hashed[i].Encode(hOut);
			}
			byte[] data = hOut.ToByteArray();
			if (version == SignaturePacket.Version6) {
				sOut.Write((sbyte)((byte)(data.Length >> 24)));
				sOut.Write((sbyte)((byte)(data.Length >> 16)));
			}
			sOut.Write((sbyte)((byte)(data.Length >> 8)));
			sOut.Write((sbyte)((byte)data.Length));
			sOut.Write(data);
			// hash the "footer"
			int dataLen = sOut.ToByteArray().Length;
			sOut.Write((sbyte)((byte)version));
			sOut.Write(unchecked((sbyte)(unchecked((byte)(0xff)))));
			sOut.Write((sbyte)((byte)(dataLen >> 24)));
			sOut.Write((sbyte)((byte)(dataLen >> 16)));
			sOut.Write((sbyte)((byte)(dataLen >> 8)));
			sOut.Write((sbyte)((byte)dataLen));
		}
		catch (System.IO.IOException e) {
			throw new PgpException("exception encoding hashed data.", e);
		}
		byte[] trailer = sOut.ToByteArray();
		BlockUpdate(trailer, 0, trailer.Length);
		MPInteger[] sigValues;
		switch (contentSigner.GetKeyAlgorithm()) {
		case IPublicKeyAlgorithmTags.RSA_SIGN:
		case IPublicKeyAlgorithmTags.RSA_GENERAL:
			{
				sigValues = new MPInteger[1];
				sigValues[0] = new MPInteger(new BigInteger(1, contentSigner.GetSignature()));
				break;
			}
		case IPublicKeyAlgorithmTags.EDDSA_LEGACY:
			{
				byte[] enc = contentSigner.GetSignature();
				sigValues = new MPInteger[] { new MPInteger(new BigInteger(1, Arrays.CopyOfRange(enc, 0, enc.Length / 2))), new MPInteger(new BigInteger(1, Arrays.CopyOfRange(enc, enc.Length / 2, enc.Length))) };
				break;
			}
		case IPublicKeyAlgorithmTags.Ed25519:
		case IPublicKeyAlgorithmTags.Ed448:
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			// Contrary to EDDSA_LEGACY, the new PK algorithms Ed25519, Ed448 and the RFC 9980 algorithms
			// do not use MPI encoding
			sigValues = null;
			break;
		default:
			sigValues = PgpUtil.DsaSigToMpi(contentSigner.GetSignature());
			break;
		}
		byte[] digest = contentSigner.GetDigest();
		byte[] fingerPrint = new byte[2];
		fingerPrint[0] = digest[0];
		fingerPrint[1] = digest[1];
		SignaturePacket sigPckt;
		if (sigValues != null) {
			sigPckt = new SignaturePacket(version, sigType, contentSigner.GetKeyID(), (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(contentSigner.GetKeyAlgorithm()), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(contentSigner.GetHashAlgorithm()), hashed, unhashed, fingerPrint, sigValues, salt);
		}
		else {
			// Ed25519, Ed448 use raw encoding instead of MPI
			sigPckt = new SignaturePacket(version, sigType, contentSigner.GetKeyID(), (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(contentSigner.GetKeyAlgorithm()), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(contentSigner.GetHashAlgorithm()), hashed, unhashed, fingerPrint, contentSigner.GetSignature(), salt);
		}
		return new PgpSignature(sigPckt);
	}

	protected virtual void PrepareSignatureSubpackets() {
		switch (version) {
		case SignaturePacket.Version4:
		case SignaturePacket.Version5:
			{
				// Insert hashed signature creation time if missing
				if (PacketNotPresent(hashed, ISignatureSubpacketTags.CREATION_TIME)) {
					hashed = InsertSubpacket(hashed, new SignatureCreationTime(false, Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date())));
				}
				// Insert unhashed issuer key-ID if missing
				if (PacketNotPresent(hashed, ISignatureSubpacketTags.ISSUER_KEY_ID) && PacketNotPresent(unhashed, ISignatureSubpacketTags.ISSUER_KEY_ID)) {
					unhashed = InsertSubpacket(unhashed, new IssuerKeyId(false, contentSigner.GetKeyID()));
				}
				break;
			}
		case SignaturePacket.Version6:
			{
				// Insert hashed signature creation time if missing
				if (PacketNotPresent(hashed, ISignatureSubpacketTags.CREATION_TIME)) {
					hashed = InsertSubpacket(hashed, new SignatureCreationTime(false, Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date())));
				}
				// Insert hashed issuer fingerprint subpacket if missing
				if (PacketNotPresent(hashed, ISignatureSubpacketTags.ISSUER_FINGERPRINT) && PacketNotPresent(unhashed, ISignatureSubpacketTags.ISSUER_FINGERPRINT) && signingPubKey != null) {
					hashed = InsertSubpacket(hashed, new IssuerFingerprint(true, version, signingPubKey.GetFingerprint()));
				}
				break;
			}
		}
	}

	/*
	 * Generate a certification for the passed in id and key.
	 *
	 * @param id     the id we are certifying against the public key.
	 * @param pubKey the key we are certifying against the id.
	 * @return the certification.
	 * @throws PGPException
	 */
	public virtual PgpSignature GenerateCertification(string id, PgpPublicKey pubKey) {
		UpdateWithPublicKey(pubKey);
		//
		// hash in the id
		//
		UpdateWithIdData(0xb4, global::Org.BouncyCastle.Utilities.Strings.ToUtf8ByteArray(id));
		return this.Generate();
	}

	/*
	 * Generate a certification for the passed in user-id in its raw byte form, as it is held in
	 * its user-id packet. RFC 9580 only recommends UTF-8 for user-ids, so a user-id that is not
	 * valid UTF-8 is certified over its bytes as they are.
	 *
	 * @param rawID  the id we are certifying against the public key, in raw byte form.
	 * @param pubKey the key we are certifying against the id.
	 * @return the certification.
	 * @throws PGPException
	 */
	public virtual PgpSignature GenerateCertification(byte[] rawID, PgpPublicKey pubKey) {
		UpdateWithPublicKey(pubKey);
		//
		// hash in the id
		//
		UpdateWithIdData(0xb4, rawID);
		return this.Generate();
	}

	/*
	 * Generate a certification for the passed in userAttributes
	 *
	 * @param userAttributes the id we are certifying against the public key.
	 * @param pubKey         the key we are certifying against the id.
	 * @return the certification.
	 * @throws PGPException
	 */
	public virtual PgpSignature GenerateCertification(PgpUserAttributeSubpacketVector userAttributes, PgpPublicKey pubKey) {
		UpdateWithPublicKey(pubKey);
		GetAttributesHash(userAttributes);
		return this.Generate();
	}

	/*
	 * Generate a certification for the passed in key against the passed in
	 * master key.
	 *
	 * @param masterKey the key we are certifying against.
	 * @param pubKey    the key we are certifying.
	 * @return the certification.
	 * @throws PGPException
	 */
	public virtual PgpSignature GenerateCertification(PgpPublicKey masterKey, PgpPublicKey pubKey) {
		UpdateWithPublicKey(masterKey);
		UpdateWithPublicKey(pubKey);
		return this.Generate();
	}

	/*
	 * Generate a certification, such as a revocation, for the passed in key.
	 *
	 * @param pubKey the key we are certifying.
	 * @return the certification.
	 * @throws PGPException
	 */
	public virtual PgpSignature GenerateCertification(PgpPublicKey pubKey) {
		if ((sigType == PgpSignature.SubkeyRevocation || sigType == PgpSignature.SubkeyBinding) && !pubKey.IsMasterKey) {
			throw new System.ArgumentException("certifications involving subkey requires public key of revoking key as well.");
		}
		UpdateWithPublicKey(pubKey);
		return this.Generate();
	}

	private bool PacketNotPresent(SignatureSubpacket[] packets, int type) {
		for (int i = 0; i != packets.Length; i++) {
			if (packets[i].GetType() == type) {
				return false;
			}
		}
		return true;
	}

	private SignatureSubpacket[] InsertSubpacket(SignatureSubpacket[] packets, SignatureSubpacket subpacket) {
		SignatureSubpacket[] tmp = new SignatureSubpacket[packets.Length + 1];
		tmp[0] = subpacket;
		JavaSystem.Arraycopy(packets, 0, tmp, 1, packets.Length);
		return tmp;
	}
}
