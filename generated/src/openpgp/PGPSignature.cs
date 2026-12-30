namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using Ed448 = Org.BouncyCastle.Math.EC.Rfc8032.Ed448;
using HashUtilities = Org.BouncyCastle.Bcpg.HashUtilities;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using IRevocationReasonTags = Org.BouncyCastle.Bcpg.Sig.IRevocationReasonTags;
using IssuerFingerprint = Org.BouncyCastle.Bcpg.Sig.IssuerFingerprint;
using IssuerKeyId = Org.BouncyCastle.Bcpg.Sig.IssuerKeyId;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using MPInteger = Org.BouncyCastle.Bcpg.MPInteger;
using Packet = Org.BouncyCastle.Bcpg.Packet;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using RevocationReason = Org.BouncyCastle.Bcpg.RevocationReason;
using SignaturePacket = Org.BouncyCastle.Bcpg.SignaturePacket;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using TrustPacket = Org.BouncyCastle.Bcpg.TrustPacket;

/*
 * A PGP signature object.
 */
public partial class PgpSignature : PgpDefaultSignatureGenerator {
	/*
	 * The signature is made over some binary data.
	 * No preprocessing is applied.
	 * <br>
	 * This signature type is used to create data signatures.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-binary-signature-type-id-0x">
	 * RFC9580 - Binary Signature of a Document</a>
	 */
	public const int BinaryDocument = 0x00;

	/*
	 * The signature is made over text data.
	 * In a preprocessing step, the text data is canonicalized (line endings may be altered).
	 * <br>
	 * This signature type is used to create data signatures.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-text-signature-type-id-0x01">
	 * RFC9580 - Text Signature of a Canonical Document</a>
	 */
	public const int CanonicalTextDocument = 0x01;

	/*
	 * The signature is made only over its own signature subpackets.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-standalone-signature-type-i">
	 * RFC9580 - Standalone Signature</a>
	 */
	public const int StandAlone = 0x02;

	/*
	 * Generic certification over a user-id or user-attribute.
	 * The issuer of a generic certification does not make any claims as to what extent they checked
	 * the authenticity of the identity claim.
	 * <br>
	 * This signature type is used to bind user information to primary keys, or to certify the identity claim
	 * of a third party.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-generic-certification-signa">
	 * RFC9580 - Generic Certification Signature of a User ID and Public Key Packet</a>
	 */
	public const int DefaultCertification = 0x10;

	/*
	 * Persona certification over a user-id or user-attribute.
	 * The issuer of a persona certification did explicitly not check the authenticity of the identity claim.
	 * <br>
	 * This signature type is used to bind user information to primary keys, or to certify the identity claim
	 * of a third party.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-persona-certification-signa">
	 * RFC9580 - Persona Certification Signature of a User ID and Public Key Packet</a>
	 */
	public const int NoCertification = 0x11;

	/*
	 * Casual certification over a user-id or user-attribute.
	 * The issuer of a casual certification did some casual verification to check the authenticity of the
	 * identity claim.
	 * <br>
	 * This signature type is used to bind user information to primary keys, or to certify the identity claim
	 * of a third party.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-casual-certification-signat">
	 * RFC9580 - Casual Certification of a User ID an Public Key Packet</a>
	 */
	public const int CasualCertification = 0x12;

	/*
	 * Positive certification over a user-id or user-attribute.
	 * The issuer of a positive certification did extensive effort to check the authenticity of the identity claim.
	 * <br>
	 * This signature type is used to bind user information to primary keys, or to certify the identity claim
	 * of a third party.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-positive-certification-sign">
	 * RFC9580 - Positive Certification Signature of a User ID and Public Key Packet</a>
	 */
	public const int PositiveCertification = 0x13;

	/*
	 * Subkey Binding Signature to bind a subkey to a primary key.
	 * This signature type is used to bind a subkey to the primary key of a certificate.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-subkey-binding-signature-ty">
	 * RFC9580 - Subkey Binding Signature</a>
	 */
	public const int SubkeyBinding = 0x18;

	/*
	 * Primary-Key Binding Signature to bind a signing-capable subkey to a primary key.
	 * This (back-) signature is used as an embedded signature in a {@link #SUBKEY_BINDING} signature and acts as
	 * a claim by the subkey, stating that it is in fact a subkey of the primary key.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-primary-key-binding-signatu">
	 * RFC9580 - Primary Key Binding Signature</a>
	 */
	public const int PrimaryKeyBinding = 0x19;

	/*
	 * The signature is made directly over a primary key.
	 * If issued as a self-signature, its contents apply to the whole certificate, meaning this signature
	 * is appropriate to set algorithm preferences which also apply to its subkeys.
	 * Issued as a signature over a third-party certificate, it can be used to mark said certificate as a CA.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-direct-key-signature-type-i">
	 * RFC9580 - Direct Key Signature</a>
	 */
	public const int DirectKey = 0x1f;

	/*
	 * The signature is used to revoke a primary key (and in turn the whole certificate with all its subkeys).
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-key-revocation-signature-ty">
	 * RFC9580 - Key Revocation Signature</a>
	 */
	public const int KeyRevocation = 0x20;

	/*
	 * The signature is used to revoke the binding of a particular subkey.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-subkey-revocation-signature">
	 * RFC9580 - Subkey Revocation Signature</a>
	 */
	public const int SubkeyRevocation = 0x28;

	/*
	 * The signature is used to revoke a user-id certification signature
	 * ({@link #DEFAULT_CERTIFICATION}, {@link #NO_CERTIFICATION}, {@link #CASUAL_CERTIFICATION},
	 * {@link #POSITIVE_CERTIFICATION}) or {@link #DIRECT_KEY} signature.
	 * Issued as a self-signature, it can be used to revoke an identity claim.
	 * Issued over a third-party certificate, it revokes the attestation of the third-party's claim.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-certification-revocation-si">
	 * RFC9580 - Certification Revocation Signature</a>
	 */
	public const int CertificationRevocation = 0x30;

	/*
	 * The signature is only meaningful for the timestamp contained in it.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-timestamp-signature-type-id">
	 * RFC9580 - Timestamp Signature</a>
	 */
	public const int Timestamp = 0x40;

	/*
	 * This signature is issued over another signature and can act as an attestation of that signature.
	 * This concept can be used to "approve" third-party certifications over the own key, allowing
	 * third-party certifications to be published on key-servers that usually strip such signatures
	 * to prevent certificate flooding.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-third-party-confirmation-si">
	 * RFC9580 - Third-Party Confirmation Signature/a>
	 */
	public const int ThirdPartyConfirmation = 0x50;

	internal readonly SignaturePacket sigPck;

	private readonly TrustPacket trustPck;

	private volatile IPgpContentVerifier verifier;

	private IPgpContentVerifier legacyTextVerifier;

	private static SignaturePacket Cast(Packet packet) {
		if (!(packet is SignaturePacket)) {
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		return (SignaturePacket)packet;
	}

	/*
	 * Parse a {@link PGPSignature} from an OpenPGP packet input stream.
	 *
	 * @param pIn packet input stream
	 * @throws IOException
	 * @throws PGPException
	 */
	public PgpSignature(BcpgInputStream pIn) : this(Cast(pIn.ReadPacket())) {
	}

	internal PgpSignature(PgpSignature signature) : base(signature.Version) {
		sigPck = signature.sigPck;
		sigType = signature.sigType;
		trustPck = signature.trustPck;
	}

	internal PgpSignature(SignaturePacket sigPacket) : this(sigPacket, null) {
	}

	internal PgpSignature(SignaturePacket sigPacket, TrustPacket trustPacket) : base(sigPacket.Version) {
		this.sigPck = sigPacket;
		this.sigType = sigPck.SignatureType;
		this.trustPck = trustPacket;
	}

	/*
	 * Return the OpenPGP version number for this signature.
	 *
	 * @return signature version number.
	 */
	public virtual int Version {
		get {
			return sigPck.Version;
		}
	}

	/*
	 * Return the key algorithm associated with this signature.
	 *
	 * @return signature key algorithm.
	 */
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag KeyAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(((int)sigPck.KeyAlgorithm));
		}
	}

	/*
	 * Return the hash algorithm associated with this signature.
	 *
	 * @return signature hash algorithm.
	 */
	public virtual global::Org.BouncyCastle.Bcpg.HashAlgorithmTag HashAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)sigPck.HashAlgorithm));
		}
	}

	/*
	 * Return the digest prefix of the signature.
	 *
	 * @return digest prefix
	 */
	public virtual byte[] GetDigestPrefix() {
		return sigPck.GetFingerprint();
	}

	/*
	 * Return true if this signature represents a certification.
	 *
	 * @return true if this signature represents a certification, false otherwise.
	 */
	public virtual bool IsCertification() {
		return IsCertification(SignatureType);
	}

	/*
	 * Initialize the signature for verification.
	 *
	 * @param verifierBuilderProvider provide the implementation for signature verification
	 * @param pubKey                  issuer public key
	 * @throws PGPException
	 */
	public virtual void Init(IPgpContentVerifierBuilderProvider verifierBuilderProvider, PgpPublicKey pubKey) {
		if (sigType == 0xFF) {
			throw new PgpException("Illegal signature type 0xFF provided.");
		}
		if (Version == SignaturePacket.Version6 && pubKey.Version != PublicKeyPacket.Version6) {
			throw new PgpException("MUST NOT verify v6 signature with non-v6 key.");
		}
		if (Version == SignaturePacket.Version4 && pubKey.Version != PublicKeyPacket.Version4) {
			throw new PgpException("MUST NOT verify v4 signature with non-v4 key.");
		}
		if (PublicKeyUtils.IsPQCAlgorithm(((int)KeyAlgorithm)) && Version != SignaturePacket.Version6) {
			// RFC 9980 sec. 5.3.1 and 6.2.1: the PQ(/T) signature algorithms MUST be used only with v6 signatures
			throw new PgpException("public key algorithm " + ((int)KeyAlgorithm) + " MUST only be used with version 6 signatures (RFC 9980), not version " + Version);
		}
		IPgpContentVerifierBuilder verifierBuilder = CreateVerifierProvider(verifierBuilderProvider);
		Init(verifierBuilder.Build(pubKey));
		if (sigType == CanonicalTextDocument && PgpDefaultSignatureGenerator.IsLegacyTextFormAllowed()) {
			// a second hash over the pre-1.87 form, consulted only if the data held a bare CR
			// and the signature does not verify over the current form (github #2553).
			legacyTextVerifier = verifierBuilder.Build(pubKey);
			legacyTextSigOut = legacyTextVerifier.GetOutputStream();
			UpdateWithSalt(legacyTextSigOut);
		}
	}

	internal virtual IPgpContentVerifierBuilder CreateVerifierProvider(IPgpContentVerifierBuilderProvider verifierBuilderProvider) {
		return verifierBuilderProvider.Get(((int)sigPck.KeyAlgorithm), ((int)sigPck.HashAlgorithm));
	}

	internal virtual void Init(IPgpContentVerifier verifier) {
		this.verifier = verifier;
		this.legacyTextVerifier = null;
		ResetTextState();
		this.sigOut = verifier.GetOutputStream();
		CheckSaltSize();
		UpdateWithSalt(sigOut);
	}

	private void CheckSaltSize() {
		if (Version != SignaturePacket.Version6) {
			return;
		}
		int expectedSaltSize = HashUtilities.GetV6SignatureSaltSizeInBytes((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)HashAlgorithm)));
		if (expectedSaltSize != sigPck.GetSalt().Length) {
			throw new PgpException("RFC9580 defines the salt size for " + PgpUtil.GetDigestName(((int)HashAlgorithm)) + " as " + expectedSaltSize + " octets, but signature has " + sigPck.GetSalt().Length + " octets.");
		}
	}

	private void UpdateWithSalt(OutputStream @out) {
		if (Version == SignaturePacket.Version6) {
			try {
				@out.Write(sigPck.GetSalt());
			}
			catch (System.IO.IOException e) {
				throw new PgpException("Could not update with salt.", e);
			}
		}
	}

	/*
	 * Finish the verification and return true if the signature is "correct".
	 * Note: The fact that this method returned <pre>true</pre> does not yet mean that the signature is valid.
	 * A correct signature may very well be expired, the issuer key may be revoked, etc.
	 * All these constraints are not checked by this method.
	 *
	 * @return true if the signature is correct
	 * @throws PGPException
	 */
	public virtual bool Verify() {
		byte[] trailer = this.GetSignatureTrailer();
		try {
			sigOut.Write(trailer);
			sigOut.Close();
		}
		catch (System.IO.IOException e) {
			throw new PgpException(e.Message, e);
		}
		if (verifier.Verify(this.GetSignature())) {
			return true;
		}
		return VerifyLegacyTextForm(legacyTextVerifier, trailer, this.GetSignature());
	}

	/*
	 * Verify the signature as certifying the passed in public key as associated
	 * with the passed in user attributes.
	 *
	 * @param userAttributes user attributes the key was stored under
	 * @param key            the key to be verified.
	 * @return true if the signature matches, false otherwise.
	 * @throws PGPException
	 */
	public virtual bool VerifyCertification(PgpUserAttributeSubpacketVector userAttributes, PgpPublicKey key) {
		if (verifier == null) {
			throw new PgpException("PGPSignature not initialised - call init().");
		}
		if (!IsCertification(sigType) && CertificationRevocation != sigType) {
			throw new PgpException("signature is neither a certification signature nor a certification revocation.");
		}
		return DoVerifyCertification(userAttributes, key);
	}

	internal virtual bool DoVerifyCertification(PgpUserAttributeSubpacketVector userAttributes, PgpPublicKey key) {
		UpdateWithPublicKey(key);
		GetAttributesHash(userAttributes);
		AddTrailer();
		return verifier.Verify(this.GetSignature());
	}

	/*
	 * Verify the signature as certifying the passed in public key as associated
	 * with the passed in id.
	 *
	 * @param id  id the key was stored under
	 * @param key the key to be verified.
	 * @return true if the signature matches, false otherwise.
	 * @throws PGPException
	 */
	public virtual bool VerifyCertification(string id, PgpPublicKey key) {
		return VerifyCertification(global::Org.BouncyCastle.Utilities.Strings.ToUtf8ByteArray(id), key);
	}

	/*
	 * Verify the signature as certifying the passed in public key as associated
	 * with the passed in rawID.
	 *
	 * @param rawID id the key was stored under in its raw byte form.
	 * @param key   the key to be verified.
	 * @return true if the signature matches, false otherwise.
	 * @throws PGPException
	 */
	public virtual bool VerifyCertification(byte[] rawID, PgpPublicKey key) {
		if (verifier == null) {
			throw new PgpException("PGPSignature not initialised - call init().");
		}
		if (!IsCertification(sigType) && CertificationRevocation != sigType) {
			throw new PgpException("signature is neither a certification signature nor a certification revocation.");
		}
		return DoVerifyCertification(rawID, key);
	}

	private static bool IsForbiddenPQCBindingHash(int hashAlgorithm) {
		return hashAlgorithm == IHashAlgorithmTags.MD5 || hashAlgorithm == IHashAlgorithmTags.SHA1 || hashAlgorithm == IHashAlgorithmTags.RIPEMD160;
	}

	internal virtual bool DoVerifyCertification(byte[] rawID, PgpPublicKey key) {
		UpdateWithPublicKey(key);
		//
		// hash in the rawID
		//
		UpdateWithIdData(0xb4, rawID);
		AddTrailer();
		return verifier.Verify(this.GetSignature());
	}

	/*
	 * Verify a certification for the passed in key against the passed in
	 * master key.
	 *
	 * @param masterKey the key we are verifying against.
	 * @param pubKey    the key we are verifying.
	 * @return true if the certification is valid, false otherwise.
	 * @throws PGPException
	 */
	public virtual bool VerifyCertification(PgpPublicKey masterKey, PgpPublicKey pubKey) {
		if (verifier == null) {
			throw new PgpException("PGPSignature not initialised - call init().");
		}
		if (SubkeyBinding != sigType && PrimaryKeyBinding != sigType && SubkeyRevocation != sigType) {
			throw new PgpException("signature is not a key binding signature.");
		}
		if (sigType == SubkeyBinding && PublicKeyUtils.IsPQCAlgorithm(((int)pubKey.Algorithm)) && IsForbiddenPQCBindingHash(((int)HashAlgorithm))) {
			// RFC 9980 sec. 7.2: a subkey binding signature over a PQ(/T) key MUST NOT be made with MD5, SHA-1 or
			// RIPEMD-160 and a receiving implementation MUST treat such a signature as invalid
			return false;
		}
		return DoVerifyCertification(masterKey, pubKey);
	}

	internal virtual bool DoVerifyCertification(PgpPublicKey masterKey, PgpPublicKey pubKey) {
		UpdateWithPublicKey(masterKey);
		UpdateWithPublicKey(pubKey);
		AddTrailer();
		return verifier.Verify(this.GetSignature());
	}

	private void AddTrailer() {
		try {
			sigOut.Write(sigPck.GetSignatureTrailer());
			sigOut.Close();
		}
		catch (System.IO.IOException e) {
			throw new PgpRuntimeOperationException(e.Message, e);
		}
	}

	/*
	 * Verify a key certification, such as a revocation, for the passed in key.
	 *
	 * @param pubKey the key we are checking.
	 * @return true if the certification is valid, false otherwise.
	 * @throws PGPException
	 */
	public virtual bool VerifyCertification(PgpPublicKey pubKey) {
		if (verifier == null) {
			throw new PgpException("PGPSignature not initialised - call init().");
		}
		if (this.SignatureType != KeyRevocation && this.SignatureType != DirectKey) {
			throw new System.InvalidOperationException("signature is not a key signature");
		}
		return DoVerifyCertification(pubKey);
	}

	internal virtual bool DoVerifyCertification(PgpPublicKey pubKey) {
		UpdateWithPublicKey(pubKey);
		AddTrailer();
		return verifier.Verify(this.GetSignature());
	}

	/*
	 * Return the type id of the signature.
	 *
	 * @return type id
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-types">
	 * RFC9580 - Signature Types</a>
	 */
	public virtual int SignatureType {
		get {
			return sigPck.SignatureType;
		}
	}

	/*
	 * Return the id of the key that created the signature.
	 * Note: Since signatures of version 4 or later encode the issuer information inside a
	 * signature subpacket ({@link IssuerKeyID} or {@link IssuerFingerprint}), there is not
	 * a single source of truth for the key-id.
	 * To match any suitable issuer keys, use {@link #getKeyIdentifiers()} instead.
	 *
	 * @return keyID of the signatures corresponding key.
	 */
	public virtual long KeyId {
		get {
			return sigPck.KeyId;
		}
	}

	/*
	 * Create a list of {@link KeyIdentifier} objects, for all {@link IssuerFingerprint}
	 * and {@link IssuerKeyID} signature subpackets found in either the hashed or unhashed areas
	 * of the signature.
	 *
	 * @return all detectable {@link KeyIdentifier KeyIdentifiers}
	 */
	public virtual List<KeyIdentifier> GetKeyIdentifiers() {
		List<KeyIdentifier> identifiers = new ArrayList<KeyIdentifier>();
		if (Version <= SignaturePacket.Version3) {
			identifiers.Add(new KeyIdentifier(KeyId));
		}
		else {
			identifiers.AddAll(GetHashedKeyIdentifiers());
			identifiers.AddAll(GetUnhashedKeyIdentifiers());
		}
		return identifiers;
	}

	public virtual bool HasKeyIdentifier(KeyIdentifier identifier) {
		for (Iterator<object> it = GetKeyIdentifiers().Iterator(); it.HasNext(); ) {
			if (((KeyIdentifier)it.Next()).MatchesExplicit(identifier)) {
				return true;
			}
		}
		return false;
	}

	/*
	 * Return a list of all {@link KeyIdentifier KeyIdentifiers} that could be derived from
	 * any {@link IssuerFingerprint} or {@link IssuerKeyID} subpackets of the hashed signature
	 * subpacket area.
	 *
	 * @return hashed key identifiers
	 */
	public virtual List<KeyIdentifier> GetHashedKeyIdentifiers() {
		return ExtractKeyIdentifiers(sigPck.GetHashedSubPackets());
	}

	/*
	 * Return a list of all {@link KeyIdentifier KeyIdentifiers} that could be derived from
	 * any {@link IssuerFingerprint} or {@link IssuerKeyID} subpackets of the unhashed signature
	 * subpacket area.
	 *
	 * @return unhashed key identifiers
	 */
	public virtual List<KeyIdentifier> GetUnhashedKeyIdentifiers() {
		return ExtractKeyIdentifiers(sigPck.GetUnhashedSubPackets());
	}

	private List<KeyIdentifier> ExtractKeyIdentifiers(SignatureSubpacket[] subpackets) {
		List<KeyIdentifier> identifiers = new ArrayList<KeyIdentifier>();
		for (int idx = 0; idx != subpackets.Length; idx++) {
			SignatureSubpacket s = subpackets[idx];
			if (s is IssuerFingerprint) {
				IssuerFingerprint issuer = (IssuerFingerprint)s;
				identifiers.Add(new KeyIdentifier(issuer.GetFingerprint()));
			}
			if (s is IssuerKeyId) {
				IssuerKeyId issuer = (IssuerKeyId)s;
				identifiers.Add(new KeyIdentifier(issuer.KeyId));
			}
		}
		return identifiers;
	}

	/*
	 * Return the creation time of the signature.
	 *
	 * @return the signature creation time.
	 */
	public virtual System.DateTime CreationTime {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date(sigPck.CreationTime));
		}
	}

	public virtual byte[] GetSignatureTrailer() {
		return sigPck.GetSignatureTrailer();
	}

	/*
	 * Return true if the signature has either hashed or unhashed subpackets.
	 *
	 * @return true if either hashed or unhashed subpackets are present, false otherwise.
	 */
	public virtual bool HasSubpackets {
		get {
			return sigPck.GetHashedSubPackets() != null || sigPck.GetUnhashedSubPackets() != null;
		}
	}

	/*
	 * Return the hashed subpackets of the signature.
	 * Hashed signature subpackets are covered by the signature.
	 *
	 * @return hashed signature subpackets
	 */
	public virtual PgpSignatureSubpacketVector GetHashedSubPackets() {
		return CreateSubpacketVector(sigPck.GetHashedSubPackets());
	}

	/*
	 * Return the unhashed subpackets of the signature.
	 * As unhashed signature subpackets are NOT covered by the signature, an attacker might inject false
	 * information after the fact, therefore only "self-authenticating" information from this area can
	 * be trusted.
	 * Self-authenticating information are for example the {@link org.bouncycastle.bcpg.sig.IssuerKeyID}
	 * or {@link org.bouncycastle.bcpg.sig.IssuerFingerprint}, whose authenticity can be confirmed by
	 * verifying the signature using the declared key.
	 *
	 * @return unhashed signature subpackets
	 */
	public virtual PgpSignatureSubpacketVector GetUnhashedSubPackets() {
		return CreateSubpacketVector(sigPck.GetUnhashedSubPackets());
	}

	private PgpSignatureSubpacketVector CreateSubpacketVector(SignatureSubpacket[] pcks) {
		if (pcks != null) {
			return new PgpSignatureSubpacketVector(pcks);
		}
		return null;
	}

	/*
	 * Return the salt of a v6 signature.
	 *
	 * @return salt
	 */
	internal virtual byte[] GetSalt() {
		return sigPck.GetSalt();
	}

	/*
	 * Return the cryptographic raw signature contained in the OpenPGP signature packet.
	 * The value is dependent on the signing algorithm.
	 *
	 * @return cryptographic signature
	 * @throws PGPException
	 */
	public virtual byte[] GetSignature() {
		MPInteger[] sigValues = sigPck.GetSignature();
		byte[] signature;
		if (sigValues != null) {
			if (sigValues.Length == 1) {
				signature = BigIntegers.AsUnsignedByteArray(sigValues[0].Value);
			}
			else if (((int)KeyAlgorithm) == IPublicKeyAlgorithmTags.EDDSA_LEGACY) {
				byte[] a = BigIntegers.AsUnsignedByteArray(sigValues[0].Value);
				byte[] b = BigIntegers.AsUnsignedByteArray(sigValues[1].Value);
				if (a.Length + b.Length > Ed25519.SignatureSize) {
					if (a.Length > Ed448.PublicKeySize || b.Length > Ed448.SignatureSize) {
						throw new PgpException("Malformed Ed448 signature encoding (too long).");
					}
					signature = new byte[Ed448.SignatureSize];
					JavaSystem.Arraycopy(a, 0, signature, Ed448.PublicKeySize - a.Length, a.Length);
					JavaSystem.Arraycopy(b, 0, signature, Ed448.SignatureSize - b.Length, b.Length);
				}
				else {
					if (a.Length > Ed25519.PublicKeySize || b.Length > Ed25519.SignatureSize) {
						throw new PgpException("Malformed Ed25519 signature encoding (too long).");
					}
					signature = new byte[Ed25519.SignatureSize];
					JavaSystem.Arraycopy(a, 0, signature, Ed25519.PublicKeySize - a.Length, a.Length);
					JavaSystem.Arraycopy(b, 0, signature, Ed25519.SignatureSize - b.Length, b.Length);
				}
			}
			else {
				try {
					Asn1EncodableVector v = new Asn1EncodableVector();
					v.Add(new DerInteger(sigValues[0].Value));
					v.Add(new DerInteger(sigValues[1].Value));
					signature = (new DerSequence(v)).GetEncoded();
				}
				catch (System.IO.IOException e) {
					throw new PgpException("exception encoding DSA sig.", e);
				}
			}
		}
		else {
			signature = sigPck.GetSignatureBytes();
		}
		return signature;
	}

	/*
	 * Return the OpenPGP packet encoding of the signature.
	 *
	 * @return OpenPGP packet encoding
	 * @throws IOException
	 */
	public virtual byte[] GetEncoded() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		this.Encode(bOut);
		return bOut.ToByteArray();
	}

	/*
	 * Return an encoding of the signature, with trust packets stripped out if forTransfer is true.
	 *
	 * @param forTransfer if the purpose of encoding is to send key to other users.
	 * @return a encoded byte array representing the key.
	 * @throws IOException in case of encoding error.
	 */
	public virtual byte[] GetEncoded(bool forTransfer) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		this.Encode(bOut, forTransfer);
		return bOut.ToByteArray();
	}

	/*
	 * Encode the signature to an OpenPGP packet stream.
	 * This method does not strip out any trust packets.
	 *
	 * @param outStream packet stream
	 * @throws IOException
	 */
	public virtual void Encode(System.IO.Stream outStream) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		Encode(outStream_, false);
	}

	/*
	 * Encode the signature to outStream, with trust packets stripped out if forTransfer is true.
	 *
	 * @param outStream   stream to write the key encoding to.
	 * @param forTransfer if the purpose of encoding is to send key to other users.
	 * @throws IOException in case of encoding error.
	 */
	public virtual void Encode(System.IO.Stream outStream, bool forTransfer) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		// Exportable signatures MUST NOT be exported if forTransfer==true
		if (forTransfer && ((GetHashedSubPackets() != null && !GetHashedSubPackets().IsExportable()) || (GetUnhashedSubPackets() != null && !GetUnhashedSubPackets().IsExportable()))) {
			return;
		}
		BcpgOutputStream @out = BcpgOutputStream.Wrap(outStream_);
		@out.WritePacket(sigPck);
		if (!forTransfer && trustPck != null) {
			@out.WritePacket(trustPck);
		}
	}

	/*
	 * Return true if the passed in signature type represents a certification, false if the signature type is not.
	 *
	 * @param signatureType
	 * @return true if signatureType is a certification, false otherwise.
	 */
	public static bool IsCertification(int signatureType) {
		return DefaultCertification == signatureType || NoCertification == signatureType || CasualCertification == signatureType || PositiveCertification == signatureType;
	}

	public static bool IsRevocation(int signatureType) {
		return KeyRevocation == signatureType || CertificationRevocation == signatureType || SubkeyRevocation == signatureType;
	}

	public virtual bool IsHardRevocation() {
		if (!IsRevocation(SignatureType)) {
			return false;
			// no revocation
		}
		if (!HasSubpackets) {
			return true;
			// consider missing subpackets (and therefore missing reason) as hard revocation
		}
		// only consider reasons from the hashed packet area
		RevocationReason reason = GetHashedSubPackets() != null ? GetHashedSubPackets().GetRevocationReason() : null;
		if (reason == null) {
			return true;
			// missing reason packet is hard
		}
		byte code = (byte)reason.GetRevocationReason();
		if ((sbyte)code >= 100 && (sbyte)code <= 110) {
			// private / experimental reasons are considered hard
			return true;
		}
		// Reason is not from the set of known soft reasons
		return code != IRevocationReasonTags.KEY_SUPERSEDED && code != IRevocationReasonTags.KEY_RETIRED && code != IRevocationReasonTags.USER_NO_LONGER_VALID;
	}

	/*
	 * Return true, if the cryptographic signature encoding of the two signatures match.
	 *
	 * @param sig1 first signature
	 * @param sig2 second signature
	 * @return true if both signatures contain the same cryptographic signature
	 */
	public static bool IsSignatureEncodingEqual(PgpSignature sig1, PgpSignature sig2) {
		return Arrays.AreEqual(sig1.sigPck.GetSignatureBytes(), sig2.sigPck.GetSignatureBytes());
	}

	/*
	 * Return true, if the two signatures are copies of the same signature, differing at most in their unhashed
	 * subpacket area. Unlike {@link #isSignatureEncodingEqual(PGPSignature, PGPSignature)} this also compares
	 * the version, the algorithms, the salt and everything the signature value is computed over (signature type
	 * and hashed subpackets, or for a version 3 signature its type, creation time and issuer key ID), so a copy
	 * whose hashed data was rewritten while the signature value was kept - which no longer verifies - is not
	 * mistaken for the original.
	 *
	 * @param sig1 first signature
	 * @param sig2 second signature
	 * @return true if both are copies of the same signature
	 */
	internal static bool IsSameSignature(PgpSignature sig1, PgpSignature sig2) {
		return (new PgpSignature.Identity(sig1)).Equals(new PgpSignature.Identity(sig2));
	}

	/*
	 * What two copies of the same signature have in common, as an index key: the test {@link #isSameSignature}
	 * applies, with the signature value and trailer encoded once at construction, so that a merge can look a
	 * signature up in an index rather than compare it against every signature already held - each comparison
	 * re-encoding both - which made merging a certificate flooded with certifications quadratic.
	 * <p>
	 * The key is ordered rather than hashed: a merge never verifies a signature, so a flooded copy can give
	 * every certification the same signature value, and every field here is the copy's to choose, so no hash
	 * of them keeps a hash table's lookups out of its collision fallback. See {@link MergeOrder}.
	 */
	internal sealed partial class Identity : Comparable<object> {
		internal readonly SignaturePacket m_packet;

		internal readonly byte[] m_trailer;

		internal readonly byte[] salt;

		internal readonly byte[] m_signatureBytes;

		internal Identity(PgpSignature signature) {
			this.m_packet = signature.sigPck;
			this.m_trailer = m_packet.GetSignatureTrailer();
			this.salt = m_packet.GetSalt();
			this.m_signatureBytes = m_packet.GetSignatureBytes();
		}

		public int CompareTo(object o) {
			PgpSignature.Identity other = (PgpSignature.Identity)o;
			SignaturePacket p1 = m_packet;
			SignaturePacket p2 = other.m_packet;
			if (p1.Version != p2.Version) {
				return p1.Version < p2.Version ? -1 : 1;
			}
			if (((int)p1.KeyAlgorithm) != ((int)p2.KeyAlgorithm)) {
				return ((int)p1.KeyAlgorithm) < ((int)p2.KeyAlgorithm) ? -1 : 1;
			}
			if (((int)p1.HashAlgorithm) != ((int)p2.HashAlgorithm)) {
				return ((int)p1.HashAlgorithm) < ((int)p2.HashAlgorithm) ? -1 : 1;
			}
			if (p1.Version < SignaturePacket.Version4 && p1.KeyId != p2.KeyId) {
				return MergeOrder.CompareLongs(p1.KeyId, p2.KeyId);
			}
			int c = Arrays.CompareUnsigned(m_trailer, other.m_trailer);
			if (c != 0) {
				return c;
			}
			c = Arrays.CompareUnsigned(salt, other.salt);
			if (c != 0) {
				return c;
			}
			return Arrays.CompareUnsigned(m_signatureBytes, other.m_signatureBytes);
		}

		public override bool Equals(object o) {
			if ((object)o == (object)this) {
				return true;
			}
			if (!(o is PgpSignature.Identity)) {
				return false;
			}
			PgpSignature.Identity other = (PgpSignature.Identity)o;
			SignaturePacket p1 = m_packet;
			SignaturePacket p2 = other.m_packet;
			if (p1.Version != p2.Version || ((int)p1.KeyAlgorithm) != ((int)p2.KeyAlgorithm) || ((int)p1.HashAlgorithm) != ((int)p2.HashAlgorithm)) {
				return false;
			}
			// only a version 2/3 signature carries the issuer key ID outside its subpackets
			if (p1.Version < SignaturePacket.Version4 && p1.KeyId != p2.KeyId) {
				return false;
			}
			return Arrays.AreEqual(m_trailer, other.m_trailer) && Arrays.AreEqual(salt, other.salt) && Arrays.AreEqual(m_signatureBytes, other.m_signatureBytes);
		}

		public override int GetHashCode() {
			return 31 * Arrays.HashCode(m_signatureBytes) + m_packet.Version;
		}
	}

	/*
	 * Join two copies of the same signature.
	 * As an entity might append additional information to an existing signatures unhashed subpacket area
	 * (e.g. an embedded {@link #THIRD_PARTY_CONFIRMATION} signature), an implementation might want to
	 * join an existing instance of a signature with an updated copy, e.g. retrieved from a key server.
	 * This method merges both signature instances by joining unhashed subpackets. The two must be copies of the
	 * same signature, differing at most in their unhashed subpacket area.
	 *
	 * @param sig1 first signature
	 * @param sig2 second signature
	 * @return merged signature
	 * @throws PGPException
	 */
	public static PgpSignature Join(PgpSignature sig1, PgpSignature sig2) {
		if (!IsSameSignature(sig1, sig2)) {
			throw new System.ArgumentException("These are different signatures.");
		}
		if (sig1.Version < SignaturePacket.Version4) {
			// Version 2/3 signatures have no subpackets, so don't need to get merged.
			return sig1;
		}
		// merge unhashed subpackets
		SignatureSubpacket[] sig1Unhashed = sig1.GetUnhashedSubPackets().packets;
		SignatureSubpacket[] sig2Unhashed = sig2.GetUnhashedSubPackets().packets;
		List<SignatureSubpacket> merged = new ArrayList<SignatureSubpacket>(global::Org.BouncyCastle.Sharpen.Arrays.AsList<SignatureSubpacket>(sig1Unhashed));
		// an ordered set lookup, not a scan of sig1's area for each of sig2's subpackets - the unhashed area is
		// not signed, so anyone can fill it, and with subpackets whose hash codes collide (see MergeOrder)
		Set<SignatureSubpacket> existing = new TreeSet<SignatureSubpacket>(MergeOrder.SIGNATURE_SUBPACKET);
		existing.AddAll(merged);
		for (int i = 0; i != sig2Unhashed.Length; i++) {
			SignatureSubpacket subpacket = sig2Unhashed[i];
			if (!existing.Contains(subpacket)) {
				merged.Add(subpacket);
			}
		}
		SignatureSubpacket[] unhashed = (SignatureSubpacket[])merged.ToArray<SignatureSubpacket>(new SignatureSubpacket[0]);
		return new PgpSignature(SignaturePacket.CopyOfWith(sig1.sigPck, unhashed));
	}
}
