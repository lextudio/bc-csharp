namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using EmbeddedSignature = Org.BouncyCastle.Bcpg.Sig.EmbeddedSignature;
using Exportable = Org.BouncyCastle.Bcpg.Sig.Exportable;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
using IRevocationKeyTags = Org.BouncyCastle.Bcpg.Sig.IRevocationKeyTags;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using IntendedRecipientFingerprint = Org.BouncyCastle.Bcpg.Sig.IntendedRecipientFingerprint;
using IssuerFingerprint = Org.BouncyCastle.Bcpg.Sig.IssuerFingerprint;
using IssuerKeyId = Org.BouncyCastle.Bcpg.Sig.IssuerKeyId;
using KeyExpirationTime = Org.BouncyCastle.Bcpg.Sig.KeyExpirationTime;
using KeyFlags = Org.BouncyCastle.Bcpg.Sig.KeyFlags;
using LibrePgpPreferredEncryptionModes = Org.BouncyCastle.Bcpg.Sig.LibrePgpPreferredEncryptionModes;
using NotationData = Org.BouncyCastle.Bcpg.Sig.NotationData;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using PolicyUri = Org.BouncyCastle.Bcpg.Sig.PolicyUri;
using PreferredAeadCiphersuites = Org.BouncyCastle.Bcpg.Sig.PreferredAeadCiphersuites;
using PreferredAlgorithms = Org.BouncyCastle.Bcpg.Sig.PreferredAlgorithms;
using PreferredKeyServer = Org.BouncyCastle.Bcpg.Sig.PreferredKeyServer;
using PrimaryUserId = Org.BouncyCastle.Bcpg.Sig.PrimaryUserId;
using RegularExpression = Org.BouncyCastle.Bcpg.Sig.RegularExpression;
using Revocable = Org.BouncyCastle.Bcpg.Sig.Revocable;
using RevocationKey = Org.BouncyCastle.Bcpg.RevocationKey;
using RevocationReason = Org.BouncyCastle.Bcpg.RevocationReason;
using SignatureCreationTime = Org.BouncyCastle.Bcpg.Sig.SignatureCreationTime;
using SignatureExpirationTime = Org.BouncyCastle.Bcpg.Sig.SignatureExpirationTime;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using SignatureTarget = Org.BouncyCastle.Bcpg.Sig.SignatureTarget;
using SignerUserId = Org.BouncyCastle.Bcpg.Sig.SignerUserId;
using TrustSignature = Org.BouncyCastle.Bcpg.Sig.TrustSignature;

/*
 * Generator for signature subpackets.
 */
public partial class PgpSignatureSubpacketGenerator {
	internal List<SignatureSubpacket> packets = new ArrayList<SignatureSubpacket>();

	/*
	 * Base constructor, creates an empty generator.
	 */
	public PgpSignatureSubpacketGenerator() {
	}

	/*
	 * Constructor for pre-initialising the generator from an existing one.
	 *
	 * @param sigSubV an initial set of subpackets.
	 */
	public PgpSignatureSubpacketGenerator(PgpSignatureSubpacketVector sigSubV) {
		if (sigSubV != null) {
			packets.AddAll(Arrays.AsList<SignatureSubpacket>(sigSubV.packets));
		}
	}

	/*
	 * Specify, whether or not the signature is revocable.
	 *
	 * @param isCritical  true if should be treated as critical, false otherwise.
	 * @param isRevocable true if the signature should be revocable, false otherwise.
	 */
	public virtual void SetRevocable(bool isCritical, bool isRevocable) {
		RemovePacketsOfType(ISignatureSubpacketTags.REVOCABLE);
		packets.Add(new Revocable(isCritical, isRevocable));
	}

	/*
	 * Specify, whether the signature should be marked as exportable.
	 * If this subpacket is missing, the signature is treated as being exportable.
	 * The subpacket is marked as critical, as is required (for non-exportable signatures) by the spec.
	 *
	 * @param isExportable true if the signature should be exportable, false otherwise.
	 */
	public virtual void SetExportable(bool isExportable) {
		SetExportable(true, isExportable);
	}

	/*
	 * Specify, whether or not the signature should be marked as exportable.
	 * If this subpacket is missing, the signature is treated as being exportable.
	 *
	 * @param isCritical   true if should be treated as critical, false otherwise.
	 * @param isExportable true if the signature should be exportable, false otherwise.
	 */
	public virtual void SetExportable(bool isCritical, bool isExportable) {
		RemovePacketsOfType(ISignatureSubpacketTags.EXPORTABLE);
		packets.Add(new Exportable(isCritical, isExportable));
	}

	/*
	 * Specify the set of features of the key.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param feature    features bitmap
	 */
	public virtual void SetFeature(bool isCritical, byte feature) {
		RemovePacketsOfType(ISignatureSubpacketTags.FEATURES);
		packets.Add(new Features(isCritical, feature));
	}

	/*
	 * Add a TrustSignature packet to the signature. The values for depth and trust are
	 * largely installation dependent but there are some guidelines in RFC 4880 -
	 * 5.2.3.13.
	 *
	 * @param isCritical  true if the packet is critical.
	 * @param depth       depth level.
	 * @param trustAmount trust amount.
	 */
	public virtual void SetTrust(bool isCritical, int depth, int trustAmount) {
		RemovePacketsOfType(ISignatureSubpacketTags.TRUST_SIG);
		packets.Add(new TrustSignature(isCritical, depth, trustAmount));
	}

	/*
	 * Set the number of seconds a key is valid for after the time of its creation. A
	 * value of zero means the key never expires.
	 * The subpacket will be marked as critical, as is recommended by the spec.
	 *
	 * @param seconds seconds from key creation to expiration
	 */
	public virtual void SetKeyExpirationTime(long seconds) {
		SetKeyExpirationTime(true, seconds);
	}

	/*
	 * Set the number of seconds a key is valid for after the time of its creation. A
	 * value of zero means the key never expires.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param seconds
	 */
	public virtual void SetKeyExpirationTime(bool isCritical, long seconds) {
		RemovePacketsOfType(ISignatureSubpacketTags.KEY_EXPIRE_TIME);
		packets.Add(new KeyExpirationTime(isCritical, seconds));
	}

	/*
	 * Set the number of seconds a signature is valid for after the time of its creation.
	 * A value of zero means the signature never expires.
	 * The subpacket will be marked as critical, as is recommended by the spec.
	 * .
	 *
	 * @param seconds seconds from signature creation to expiration
	 */
	public virtual void SetSignatureExpirationTime(long seconds) {
		SetSignatureExpirationTime(true, seconds);
	}

	/*
	 * Set the number of seconds a signature is valid for after the time of its creation.
	 * A value of zero means the signature never expires.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param seconds
	 */
	public virtual void SetSignatureExpirationTime(bool isCritical, long seconds) {
		RemovePacketsOfType(ISignatureSubpacketTags.EXPIRE_TIME);
		packets.Add(new SignatureExpirationTime(isCritical, seconds));
	}

	/*
	 * Set the creation time for the signature.
	 * The subpacket will be marked as critical, as is recommended by the spec.
	 * <p>
	 * Note: this overrides the generation of a creation time when the signature is
	 * generated.
	 *
	 * @param date date
	 */
	public virtual void SetSignatureCreationTime(Date date) {
		SetSignatureCreationTime(true, Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(date));
	}

	/*
	 * Set the creation time for the signature.
	 * <p>
	 * Note: this overrides the generation of a creation time when the signature is
	 * generated.
	 */
	public virtual void SetSignatureCreationTime(bool isCritical, System.DateTime date) {
		Date date_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(date);
		RemovePacketsOfType(ISignatureSubpacketTags.CREATION_TIME);
		packets.Add(new SignatureCreationTime(isCritical, Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(date_)));
	}

	/*
	 * Specify the preferred hash algorithms of the key.
	 * See {@link org.bouncycastle.bcpg.HashAlgorithmTags}.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param algorithms array of algorithms in descending preference
	 */
	public virtual void SetPreferredHashAlgorithms(bool isCritical, int[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.PREFERRED_HASH_ALGS);
		packets.Add(new PreferredAlgorithms((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_HASH_ALGS), isCritical, algorithms));
	}

	/*
	 * Specify the preferred symmetric encryption algorithms of the key.
	 * See {@link org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags}.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param algorithms array of algorithms in descending preference
	 */
	public virtual void SetPreferredSymmetricAlgorithms(bool isCritical, int[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.PREFERRED_SYM_ALGS);
		packets.Add(new PreferredAlgorithms((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_SYM_ALGS), isCritical, algorithms));
	}

	/*
	 * Specify the preferred compression algorithms of this key.
	 * See {@link org.bouncycastle.bcpg.CompressionAlgorithmTags}.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param algorithms array of algorithms in descending preference
	 */
	public virtual void SetPreferredCompressionAlgorithms(bool isCritical, int[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.PREFERRED_COMP_ALGS);
		packets.Add(new PreferredAlgorithms((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_COMP_ALGS), isCritical, algorithms));
	}

	/*
	 * This method is BROKEN!
	 * Specify the preferred AEAD algorithms of this key.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param algorithms array of algorithms in descending preference
	 * @deprecated use {@link #setPreferredAEADCiphersuites(boolean, PreferredAEADCiphersuites.Combination[])}
	 * or {@link #setPreferredLibrePgpEncryptionModes(boolean, int[])} instead.
	 */
	public virtual void SetPreferredAeadAlgorithms(bool isCritical, int[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS);
		packets.Add(new PreferredAlgorithms((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS), isCritical, algorithms));
	}

	/*
	 * Specify the preferred OpenPGP AEAD ciphersuites of this key.
	 *
	 * @param isCritical true, if this packet should be treated as critical, false otherwise.
	 * @param algorithms array of algorithms in descending preference
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-aead-ciphersuites">
	 * RFC9580: Preferred AEAD Ciphersuites</a>
	 */
	public virtual void SetPreferredAEADCiphersuites(bool isCritical, PreferredAeadCiphersuites.Combination[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS);
		packets.Add(new PreferredAeadCiphersuites(isCritical, algorithms));
	}

	/*
	 * Specify the preferred OpenPGP AEAD ciphersuites of this key.
	 *
	 * @param builder builder to build the ciphersuites packet from
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-aead-ciphersuites">
	 * RFC9580: Preferred AEAD Ciphersuites</a>
	 */
	public virtual void SetPreferredAEADCiphersuites(PreferredAeadCiphersuites.Builder builder) {
		RemovePacketsOfType(ISignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS);
		packets.Add(builder.Build());
	}

	/*
	 * Set the preferred encryption modes for LibrePGP keys.
	 * Note: LibrePGP is not OpenPGP. An application strictly compliant to only the OpenPGP standard will not
	 * know how to handle LibrePGP encryption modes.
	 * The LibrePGP spec states that this subpacket shall be ignored and the application shall instead assume
	 * {@link org.bouncycastle.bcpg.AEADAlgorithmTags#OCB}.
	 *
	 * @param isCritical whether the packet is critical
	 * @param algorithms list of algorithms
	 * @see <a href="https://www.ietf.org/archive/id/draft-koch-librepgp-01.html#name-preferred-encryption-modes">
	 * LibrePGP: Preferred Encryption Modes</a>
	 * @see org.bouncycastle.bcpg.AEADAlgorithmTags for possible algorithms
	 * @deprecated the use of this subpacket is deprecated in LibrePGP
	 */
	public virtual void SetPreferredLibrePgpEncryptionModes(bool isCritical, int[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.LIBREPGP_PREFERRED_ENCRYPTION_MODES);
		packets.Add(new LibrePgpPreferredEncryptionModes(isCritical, algorithms));
	}

	/*
	 * Specify the preferred key server for the signed user-id / key.
	 * Note, that the key server might also be a http/ftp etc. URI pointing to the key itself.
	 *
	 * @param isCritical true if the subpacket should be treated as critical
	 * @param uri        key server URI
	 * @deprecated use {@link #addPreferredKeyServer(boolean, String)} instead.
	 */
	public virtual void SetPreferredKeyServer(bool isCritical, string uri) {
		AddPreferredKeyServer(isCritical, uri);
	}

	/*
	 * Specify a preferred key server for the signed user-id / key.
	 * Note, that the key server might also be a http/ftp etc. URI pointing to the key itself.
	 *
	 * @param isCritical true if the subpacket should be treated as critical
	 * @param uri        key server URI
	 */
	public virtual void AddPreferredKeyServer(bool isCritical, string uri) {
		packets.Add(new PreferredKeyServer(isCritical, uri));
	}

	public virtual void AddPolicyURI(bool isCritical, string policyUri) {
		packets.Add(new PolicyUri(isCritical, policyUri));
	}

	/*
	 * Set this keys key flags.
	 * See {@link PGPKeyFlags}.
	 * The subpacket will be marked as critical, as is recommended by the spec.
	 *
	 * @param flags flags
	 */
	public virtual void SetKeyFlags(int flags) {
		SetKeyFlags(true, flags);
	}

	/*
	 * Set this keys key flags.
	 * See {@link PGPKeyFlags}.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param flags      flags
	 */
	public virtual void SetKeyFlags(bool isCritical, int flags) {
		RemovePacketsOfType(ISignatureSubpacketTags.KEY_FLAGS);
		packets.Add(new KeyFlags(isCritical, flags));
	}

	/*
	 * Add a signer user-id to the signature.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param userID     signer user-id
	 * @deprecated use {@link #addSignerUserID(boolean, String)} instead.
	 */
	public virtual void SetSignerUserId(bool isCritical, string userID) {
		AddSignerUserId(isCritical, userID);
	}

	/*
	 * Add a signer user-id to the signature.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param userID     signer user-id
	 */
	public virtual void AddSignerUserId(bool isCritical, string userID) {
		if (userID == null) {
			throw new System.ArgumentException("attempt to set null SignerUserID");
		}
		packets.Add(new SignerUserId(isCritical, userID));
	}

	/*
	 * Add a signer user-id to the signature.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param rawUserID  signer user-id
	 * @deprecated use {@link #addSignerUserID(boolean, byte[])} instead.
	 */
	public virtual void SetSignerUserId(bool isCritical, byte[] rawUserID) {
		AddSignerUserId(isCritical, rawUserID);
	}

	/*
	 * Add a signer user-id to the signature.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param rawUserID  signer user-id
	 */
	public virtual void AddSignerUserId(bool isCritical, byte[] rawUserID) {
		if (rawUserID == null) {
			throw new System.ArgumentException("attempt to set null SignerUserID");
		}
		packets.Add(new SignerUserId(isCritical, false, rawUserID));
	}

	/*
	 * Add an embedded signature packet.
	 *
	 * @param isCritical   true if should be treated as critical, false otherwise.
	 * @param pgpSignature embedded signature
	 * @throws IOException in case of an error
	 * @deprecated use {@link #addEmbeddedSignature(boolean, PGPSignature)} instead.
	 */
	public virtual void SetEmbeddedSignature(bool isCritical, PgpSignature pgpSignature) {
		AddEmbeddedSignature(isCritical, pgpSignature);
	}

	/*
	 * Add an embedded signature packet.
	 *
	 * @param isCritical   true if should be treated as critical, false otherwise.
	 * @param pgpSignature embedded signature
	 * @throws IOException in case of an error
	 */
	public virtual void AddEmbeddedSignature(bool isCritical, PgpSignature pgpSignature) {
		// Encode the signature forcing legacy packet format, such that we consistently cut off the proper amount
		// of header bytes
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, PacketFormat.Legacy);
		pgpSignature.Encode(pOut);
		pOut.Close();
		byte[] sig = bOut.ToByteArray();
		byte[] data;
		// Cut off the header bytes
		if (sig.Length - 1 > 256) {
			data = new byte[sig.Length - 3];
		}
		else {
			data = new byte[sig.Length - 2];
		}
		JavaSystem.Arraycopy(sig, sig.Length - data.Length, data, 0, data.Length);
		packets.Add(new EmbeddedSignature(isCritical, false, data));
	}

	public virtual void SetPrimaryUserId(bool isCritical, bool isPrimaryUserID) {
		RemovePacketsOfType(ISignatureSubpacketTags.PRIMARY_USER_ID);
		packets.Add(new PrimaryUserId(isCritical, isPrimaryUserID));
	}

	/*
	 * Add a notation data packet to the signature.
	 *
	 * @param isCritical      true if should be treated as critical, false otherwise.
	 * @param isHumanReadable true if the notation is human-readable.
	 * @param notationName    name of the notation key
	 * @param notationValue   value of the notation
	 * @deprecated use {@link #addNotationData(boolean, boolean, String, String)} instead.
	 */
	public virtual void SetNotationData(bool isCritical, bool isHumanReadable, string notationName, string notationValue) {
		AddNotationData(isCritical, isHumanReadable, notationName, notationValue);
	}

	/*
	 * Add a notation data packet to the signature.
	 *
	 * @param isCritical      true if should be treated as critical, false otherwise.
	 * @param isHumanReadable true if the notation is human-readable.
	 * @param notationName    name of the notation key.
	 * @param notationValue   value of the notation.
	 */
	public virtual void AddNotationData(bool isCritical, bool isHumanReadable, string notationName, string notationValue) {
		packets.Add(new NotationData(isCritical, isHumanReadable, notationName, notationValue));
	}

	/*
	 * Sets revocation reason sub packet.
	 * See {@link org.bouncycastle.bcpg.sig.RevocationReasonTags}.
	 *
	 * @param isCritical  true if should be treated as critical, false otherwise.
	 * @param reason      reason code for the revocation
	 * @param description human readable description of the revocation reason
	 */
	public virtual void SetRevocationReason(bool isCritical, byte reason, string description) {
		RemovePacketsOfType(ISignatureSubpacketTags.REVOCATION_REASON);
		packets.Add(new RevocationReason(isCritical, reason, description));
	}

	/*
	 * Adds a revocation key sub packet.
	 *
	 * @param isCritical   true if should be treated as critical, false otherwise.
	 * @param keyAlgorithm algorithm of the revocation key
	 * @param fingerprint  fingerprint of the revocation key (v4 only)
	 * @deprecated the revocation key mechanism is deprecated. Applications MUST NOT generate such a packet.
	 */
	public virtual void SetRevocationKey(bool isCritical, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, byte[] fingerprint) {
		int keyAlgorithm_ = ((int)keyAlgorithm);
		AddRevocationKey(isCritical, (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(keyAlgorithm_), fingerprint);
	}

	/*
	 * Adds a revocation key sub packet.
	 *
	 * @param isCritical   true if should be treated as critical, false otherwise.
	 * @param keyAlgorithm algorithm of the revocation key
	 * @param fingerprint  fingerprint of the revocation key (v4 only)
	 * @deprecated the revocation key mechanism is deprecated. Applications MUST NOT generate such a packet.
	 */
	public virtual void AddRevocationKey(bool isCritical, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, byte[] fingerprint) {
		int keyAlgorithm_ = ((int)keyAlgorithm);
		packets.Add(new RevocationKey(isCritical, IRevocationKeyTags.CLASS_DEFAULT, keyAlgorithm_, fingerprint));
	}

	/*
	 * Sets issuer key-id subpacket.
	 *
	 * @param isCritical true if should be treated as critical, false otherwise.
	 * @param keyID      id of the key that issued the signature
	 */
	public virtual void SetIssuerKeyID(bool isCritical, long keyID) {
		RemovePacketsOfType(ISignatureSubpacketTags.ISSUER_KEY_ID);
		packets.Add(new IssuerKeyId(isCritical, keyID));
	}

	/*
	 * Sets the signature target sub packet.
	 *
	 * @param isCritical         true if should be treated as critical, false otherwise.
	 * @param publicKeyAlgorithm algorithm of the key that issued the signature that is being referred to.
	 * @param hashAlgorithm      hash algorithm that was used to calculate the hash data.
	 * @param hashData           hash of the signature that is being referred to.
	 */
	public virtual void SetSignatureTarget(bool isCritical, int publicKeyAlgorithm, int hashAlgorithm, byte[] hashData) {
		RemovePacketsOfType(ISignatureSubpacketTags.SIGNATURE_TARGET);
		packets.Add(new SignatureTarget(isCritical, publicKeyAlgorithm, hashAlgorithm, hashData));
	}

	/*
	 * Sets the signature issuer fingerprint for the signing key.
	 *
	 * @param isCritical true if critical, false otherwise.
	 * @param secretKey  the secret key used to generate the associated signature.
	 */
	public virtual void SetIssuerFingerprint(bool isCritical, PgpSecretKey secretKey) {
		this.SetIssuerFingerprint(isCritical, secretKey.PublicKey);
	}

	/*
	 * Sets the signature issuer fingerprint for the signing key.
	 *
	 * @param isCritical true if critical, false otherwise.
	 * @param publicKey  the public key needed to verify the associated signature.
	 */
	public virtual void SetIssuerFingerprint(bool isCritical, PgpPublicKey publicKey) {
		RemovePacketsOfType(ISignatureSubpacketTags.ISSUER_FINGERPRINT);
		packets.Add(new IssuerFingerprint(isCritical, publicKey.Version, publicKey.GetFingerprint()));
	}

	/*
	 * Adds a intended recipient fingerprint for an encrypted payload the signature is associated with.
	 *
	 * @param isCritical true if critical, false otherwise.
	 * @param publicKey  the public key the encrypted payload was encrypted against.
	 * @deprecated use {@link #addIntendedRecipientFingerprint(boolean, PGPPublicKey)} instead.
	 */
	public virtual void SetIntendedRecipientFingerprint(bool isCritical, PgpPublicKey publicKey) {
		AddIntendedRecipientFingerprint(isCritical, publicKey);
	}

	/*
	 * Adds a intended recipient fingerprint for an encrypted payload the signature is associated with.
	 * The subpacket will be marked as critical, as is recommended by the spec.
	 *
	 * @param publicKey the public key the encrypted payload was encrypted against.
	 */
	public virtual void AddIntendedRecipientFingerprint(PgpPublicKey publicKey) {
		// RFC9580 states, that the packet SHOULD be critical if generated in a v6 signature,
		//  but it doesn't harm to default to critical for any signature version
		AddIntendedRecipientFingerprint(true, publicKey);
	}

	/*
	 * Adds a intended recipient fingerprint for an encrypted payload the signature is associated with.
	 *
	 * @param isCritical true if critical, false otherwise.
	 * @param publicKey  the public key the encrypted payload was encrypted against.
	 */
	public virtual void AddIntendedRecipientFingerprint(bool isCritical, PgpPublicKey publicKey) {
		packets.Add(new IntendedRecipientFingerprint(isCritical, publicKey.Version, publicKey.GetFingerprint()));
	}

	/*
	 * Add a custom subpacket.
	 * Miscellaneous subpackets are subpackets that Bouncycastle does not recognize or
	 * doesn't have first class support for.
	 *
	 * @param subpacket subpacket
	 */
	public virtual void AddCustomSubpacket(SignatureSubpacket subpacket) {
		packets.Add(subpacket);
	}

	/*
	 * Remove a previously set packet from the generator.
	 *
	 * @param packet the signature subpacket to remove.
	 */
	public virtual bool RemovePacket(SignatureSubpacket packet) {
		return packets.Remove(packet);
	}

	/*
	 * Remove all {@link SignatureSubpacket} objects of the given subpacketType from the underlying subpacket vector.
	 *
	 * @param subpacketType type to remove
	 * @return true if any packet was removed, false otherwise
	 */
	public virtual bool RemovePacketsOfType(int subpacketType) {
		bool remove = false;
		for (int i = packets.Size() - 1; i >= 0; i--) {
			if (((SignatureSubpacket)packets.Get(i)).GetType() == subpacketType) {
				packets.Remove(i);
				remove = true;
			}
		}
		return remove;
	}

	/*
	 * Return true if a particular subpacket type exists.
	 *
	 * @param type type to look for.
	 * @return true if present, false otherwise.
	 */
	public virtual bool HasSubpacket(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type) {
		int type_ = ((int)type);
		for (int i = 0; i != packets.Size(); i++) {
			if (((SignatureSubpacket)packets.Get(i)).GetType() == type_) {
				return true;
			}
		}
		return false;
	}

	/*
	 * Return all signature subpackets of the passed in type currently in
	 * the generator.
	 *
	 * @param type subpacket type code
	 * @return an array of zero or more matching subpackets.
	 */
	public virtual SignatureSubpacket[] GetSubpackets(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type) {
		int type_ = ((int)type);
		List<object> list = new ArrayList<object>();
		for (int i = 0; i != packets.Size(); i++) {
			if (((SignatureSubpacket)packets.Get(i)).GetType() == type_) {
				list.Add(packets.Get(i));
			}
		}
		return (SignatureSubpacket[])list.ToArray(new SignatureSubpacket[] {  });
	}

	public virtual PgpSignatureSubpacketVector Generate() {
		return new PgpSignatureSubpacketVector((SignatureSubpacket[])packets.ToArray<SignatureSubpacket>(new SignatureSubpacket[0]));
	}

	private bool Contains(int type) {
		for (int i = 0; i < packets.Size(); ++i) {
			if (((SignatureSubpacket)packets.Get(i)).GetType() == type) {
				return true;
			}
		}
		return false;
	}

	/*
	 * Adds a regular expression.
	 * The subpacket is marked as critical, as is recommended by the spec.
	 *
	 * @param regularExpression the regular expression
	 */
	public virtual void AddRegularExpression(string regularExpression) {
		AddRegularExpression(true, regularExpression);
	}

	/*
	 * Adds a regular expression.
	 *
	 * @param isCritical        true if should be treated as critical, false otherwise.
	 * @param regularExpression the regular expression
	 */
	public virtual void AddRegularExpression(bool isCritical, string regularExpression) {
		if (regularExpression == null) {
			throw new System.ArgumentException("attempt to set null regular expression");
		}
		packets.Add(new RegularExpression(isCritical, regularExpression));
	}
}
