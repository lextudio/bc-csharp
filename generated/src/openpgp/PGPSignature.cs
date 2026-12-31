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

/// <summary>A PGP signature object.</summary>
public partial class PgpSignature : PgpDefaultSignatureGenerator {
	/// <summary>
	/// The signature is made over some binary data.
	/// No preprocessing is applied.
	///
	/// This signature type is used to create data signatures.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-binary-signature-type-id-0x"/>
	public const int BinaryDocument = 0x00;

	/// <summary>
	/// The signature is made over text data.
	/// In a preprocessing step, the text data is canonicalized (line endings may be altered).
	///
	/// This signature type is used to create data signatures.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-text-signature-type-id-0x01"/>
	public const int CanonicalTextDocument = 0x01;

	/// <summary>The signature is made only over its own signature subpackets.</summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-standalone-signature-type-i"/>
	public const int StandAlone = 0x02;

	/// <summary>
	/// Generic certification over a user-id or user-attribute.
	/// The issuer of a generic certification does not make any claims as to what extent they checked
	/// the authenticity of the identity claim.
	///
	/// This signature type is used to bind user information to primary keys, or to certify the identity claim
	/// of a third party.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-generic-certification-signa"/>
	public const int DefaultCertification = 0x10;

	/// <summary>
	/// Persona certification over a user-id or user-attribute.
	/// The issuer of a persona certification did explicitly not check the authenticity of the identity claim.
	///
	/// This signature type is used to bind user information to primary keys, or to certify the identity claim
	/// of a third party.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-persona-certification-signa"/>
	public const int NoCertification = 0x11;

	/// <summary>
	/// Casual certification over a user-id or user-attribute.
	/// The issuer of a casual certification did some casual verification to check the authenticity of the
	/// identity claim.
	///
	/// This signature type is used to bind user information to primary keys, or to certify the identity claim
	/// of a third party.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-casual-certification-signat"/>
	public const int CasualCertification = 0x12;

	/// <summary>
	/// Positive certification over a user-id or user-attribute.
	/// The issuer of a positive certification did extensive effort to check the authenticity of the identity claim.
	///
	/// This signature type is used to bind user information to primary keys, or to certify the identity claim
	/// of a third party.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-positive-certification-sign"/>
	public const int PositiveCertification = 0x13;

	/// <summary>
	/// Subkey Binding Signature to bind a subkey to a primary key.
	/// This signature type is used to bind a subkey to the primary key of a certificate.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-subkey-binding-signature-ty"/>
	public const int SubkeyBinding = 0x18;

	/// <summary>
	/// Primary-Key Binding Signature to bind a signing-capable subkey to a primary key.
	/// This (back-) signature is used as an embedded signature in a <see cref="PgpSignature.SubkeyBinding"/> signature and acts as
	/// a claim by the subkey, stating that it is in fact a subkey of the primary key.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-primary-key-binding-signatu"/>
	public const int PrimaryKeyBinding = 0x19;

	/// <summary>
	/// The signature is made directly over a primary key.
	/// If issued as a self-signature, its contents apply to the whole certificate, meaning this signature
	/// is appropriate to set algorithm preferences which also apply to its subkeys.
	/// Issued as a signature over a third-party certificate, it can be used to mark said certificate as a CA.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-direct-key-signature-type-i"/>
	public const int DirectKey = 0x1f;

	/// <summary>
	/// The signature is used to revoke a primary key (and in turn the whole certificate with all its subkeys).
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-key-revocation-signature-ty"/>
	public const int KeyRevocation = 0x20;

	/// <summary>The signature is used to revoke the binding of a particular subkey.</summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-subkey-revocation-signature"/>
	public const int SubkeyRevocation = 0x28;

	/// <summary>
	/// The signature is used to revoke a user-id certification signature
	/// (<see cref="PgpSignature.DefaultCertification"/>, <see cref="PgpSignature.NoCertification"/>, <see cref="PgpSignature.CasualCertification"/>,
	/// <see cref="PgpSignature.PositiveCertification"/>) or <see cref="PgpSignature.DirectKey"/> signature.
	/// Issued as a self-signature, it can be used to revoke an identity claim.
	/// Issued over a third-party certificate, it revokes the attestation of the third-party's claim.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-certification-revocation-si"/>
	public const int CertificationRevocation = 0x30;

	/// <summary>The signature is only meaningful for the timestamp contained in it.</summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-timestamp-signature-type-id"/>
	public const int Timestamp = 0x40;

	/// <summary>
	/// This signature is issued over another signature and can act as an attestation of that signature.
	/// This concept can be used to "approve" third-party certifications over the own key, allowing
	/// third-party certifications to be published on key-servers that usually strip such signatures
	/// to prevent certificate flooding.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-third-party-confirmation-si"/>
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

	/// <summary>Parse a <see cref="PgpSignature"/> from an OpenPGP packet input stream.</summary>
	/// <param name="pIn">packet input stream</param>
	/// <exception cref="PgpException"></exception>
	/// <remarks>Throws <c>IOException</c></remarks>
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

	/// <summary>Return the OpenPGP version number for this signature.</summary>
	/// <returns>signature version number.</returns>
	public virtual int Version {
		get {
			return sigPck.Version;
		}
	}

	/// <summary>Return the key algorithm associated with this signature.</summary>
	/// <returns>signature key algorithm.</returns>
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag KeyAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(((int)sigPck.KeyAlgorithm));
		}
	}

	/// <summary>Return the hash algorithm associated with this signature.</summary>
	/// <returns>signature hash algorithm.</returns>
	public virtual global::Org.BouncyCastle.Bcpg.HashAlgorithmTag HashAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)sigPck.HashAlgorithm));
		}
	}

	/// <summary>Return the digest prefix of the signature.</summary>
	/// <value>digest prefix</value>
	public virtual byte[] DigestPrefix {
		get {
			return sigPck.GetFingerprint();
		}
	}

	/// <summary>Return true if this signature represents a certification.</summary>
	/// <returns>true if this signature represents a certification, false otherwise.</returns>
	public virtual bool IsCertification() {
		return IsCertification(SignatureType);
	}

	/// <summary>Initialize the signature for verification.</summary>
	/// <param name="verifierBuilderProvider">provide the implementation for signature verification</param>
	/// <param name="pubKey">issuer public key</param>
	/// <exception cref="PgpException"></exception>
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
		if (sigType == CanonicalTextDocument && PgpDefaultSignatureGenerator.IsLegacyTextFormAllowed) {
			// a second hash over the pre-1.87 form, consulted only if the data held a bare CR
			// and the signature does not verify over the current form (github #2553).
			legacyTextVerifier = verifierBuilder.Build(pubKey);
			legacyTextSigOut = legacyTextVerifier.OutputStream;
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
		this.sigOut = verifier.OutputStream;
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

	/// <summary>
	/// Finish the verification and return true if the signature is "correct".
	/// Note: The fact that this method returned
	/// </summary>
	/// <returns>true if the signature is correct</returns>
	/// <exception cref="PgpException"></exception>
	/// <remarks>
	/// <code>true</code> does not yet mean that the signature is valid.
	/// A correct signature may very well be expired, the issuer key may be revoked, etc.
	/// All these constraints are not checked by this method.
	/// </remarks>
	public virtual bool Verify() {
		byte[] trailer = this.SignatureTrailer;
		try {
			sigOut.Write(trailer);
			sigOut.Close();
		}
		catch (System.IO.IOException e) {
			throw new PgpException(e.Message, e);
		}
		if (verifier.Verify(this.Signature)) {
			return true;
		}
		return VerifyLegacyTextForm(legacyTextVerifier, trailer, this.Signature);
	}

	/// <summary>
	/// Verify the signature as certifying the passed in public key as associated
	/// with the passed in user attributes.
	/// </summary>
	/// <param name="userAttributes">user attributes the key was stored under</param>
	/// <param name="key">the key to be verified.</param>
	/// <returns>true if the signature matches, false otherwise.</returns>
	/// <exception cref="PgpException"></exception>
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
		return verifier.Verify(this.Signature);
	}

	/// <summary>
	/// Verify the signature as certifying the passed in public key as associated
	/// with the passed in id.
	/// </summary>
	/// <param name="id">id the key was stored under</param>
	/// <param name="key">the key to be verified.</param>
	/// <returns>true if the signature matches, false otherwise.</returns>
	/// <exception cref="PgpException"></exception>
	public virtual bool VerifyCertification(string id, PgpPublicKey key) {
		return VerifyCertification(global::Org.BouncyCastle.Utilities.Strings.ToUtf8ByteArray(id), key);
	}

	/// <summary>
	/// Verify the signature as certifying the passed in public key as associated
	/// with the passed in rawID.
	/// </summary>
	/// <param name="rawID">id the key was stored under in its raw byte form.</param>
	/// <param name="key">the key to be verified.</param>
	/// <returns>true if the signature matches, false otherwise.</returns>
	/// <exception cref="PgpException"></exception>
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
		return hashAlgorithm == IHashAlgorithmTags.Md5 || hashAlgorithm == IHashAlgorithmTags.Sha1 || hashAlgorithm == IHashAlgorithmTags.Ripemd160;
	}

	internal virtual bool DoVerifyCertification(byte[] rawID, PgpPublicKey key) {
		UpdateWithPublicKey(key);
		//
		// hash in the rawID
		//
		UpdateWithIdData(0xb4, rawID);
		AddTrailer();
		return verifier.Verify(this.Signature);
	}

	/// <summary>
	/// Verify a certification for the passed in key against the passed in
	/// master key.
	/// </summary>
	/// <param name="masterKey">the key we are verifying against.</param>
	/// <param name="pubKey">the key we are verifying.</param>
	/// <returns>true if the certification is valid, false otherwise.</returns>
	/// <exception cref="PgpException"></exception>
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
		return verifier.Verify(this.Signature);
	}

	private void AddTrailer() {
		try {
			sigOut.Write(sigPck.SignatureTrailer);
			sigOut.Close();
		}
		catch (System.IO.IOException e) {
			throw new PgpRuntimeOperationException(e.Message, e);
		}
	}

	/// <summary>Verify a key certification, such as a revocation, for the passed in key.</summary>
	/// <param name="pubKey">the key we are checking.</param>
	/// <returns>true if the certification is valid, false otherwise.</returns>
	/// <exception cref="PgpException"></exception>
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
		return verifier.Verify(this.Signature);
	}

	/// <summary>Return the type id of the signature.</summary>
	/// <returns>type id</returns>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-types"/>
	public virtual int SignatureType {
		get {
			return sigPck.SignatureType;
		}
	}

	/// <summary>
	/// Return the id of the key that created the signature.
	/// Note: Since signatures of version 4 or later encode the issuer information inside a
	/// signature subpacket (<see cref="IssuerKeyId"/> or <see cref="IssuerFingerprint"/>), there is not
	/// a single source of truth for the key-id.
	/// To match any suitable issuer keys, use <see cref="PgpSignature.KeyIdentifiers"/> instead.
	/// </summary>
	/// <returns>keyID of the signatures corresponding key.</returns>
	public virtual long KeyId {
		get {
			return sigPck.KeyId;
		}
	}

	/// <summary>
	/// Create a list of <see cref="KeyIdentifier"/> objects, for all <see cref="IssuerFingerprint"/>
	/// and <see cref="IssuerKeyId"/> signature subpackets found in either the hashed or unhashed areas
	/// of the signature.
	/// </summary>
	/// <value>all detectable <see cref="KeyIdentifier">KeyIdentifiers</see></value>
	public virtual List<KeyIdentifier> KeyIdentifiers {
		get {
			List<KeyIdentifier> identifiers = new ArrayList<KeyIdentifier>();
			if (Version <= SignaturePacket.Version3) {
				identifiers.Add(new KeyIdentifier(KeyId));
			}
			else {
				identifiers.AddAll(HashedKeyIdentifiers);
				identifiers.AddAll(UnhashedKeyIdentifiers);
			}
			return identifiers;
		}
	}

	public virtual bool HasKeyIdentifier(KeyIdentifier identifier) {
		for (Iterator<object> it = KeyIdentifiers.Iterator(); it.HasNext(); ) {
			if (((KeyIdentifier)it.Next()).MatchesExplicit(identifier)) {
				return true;
			}
		}
		return false;
	}

	/// <summary>
	/// Return a list of all <see cref="KeyIdentifier">KeyIdentifiers</see> that could be derived from
	/// any <see cref="IssuerFingerprint"/> or <see cref="IssuerKeyId"/> subpackets of the hashed signature
	/// subpacket area.
	/// </summary>
	/// <value>hashed key identifiers</value>
	public virtual List<KeyIdentifier> HashedKeyIdentifiers {
		get {
			return ExtractKeyIdentifiers(sigPck.HashedSubPackets);
		}
	}

	/// <summary>
	/// Return a list of all <see cref="KeyIdentifier">KeyIdentifiers</see> that could be derived from
	/// any <see cref="IssuerFingerprint"/> or <see cref="IssuerKeyId"/> subpackets of the unhashed signature
	/// subpacket area.
	/// </summary>
	/// <value>unhashed key identifiers</value>
	public virtual List<KeyIdentifier> UnhashedKeyIdentifiers {
		get {
			return ExtractKeyIdentifiers(sigPck.UnhashedSubPackets);
		}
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

	/// <summary>Return the creation time of the signature.</summary>
	/// <returns>the signature creation time.</returns>
	public virtual System.DateTime CreationTime {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date(sigPck.CreationTime));
		}
	}

	public virtual byte[] SignatureTrailer {
		get {
			return sigPck.SignatureTrailer;
		}
	}

	/// <summary>Return true if the signature has either hashed or unhashed subpackets.</summary>
	/// <returns>true if either hashed or unhashed subpackets are present, false otherwise.</returns>
	public virtual bool HasSubpackets {
		get {
			return sigPck.HashedSubPackets != null || sigPck.UnhashedSubPackets != null;
		}
	}

	/// <summary>
	/// Return the hashed subpackets of the signature.
	/// Hashed signature subpackets are covered by the signature.
	/// </summary>
	/// <value>hashed signature subpackets</value>
	public virtual PgpSignatureSubpacketVector HashedSubPackets {
		get {
			return CreateSubpacketVector(sigPck.HashedSubPackets);
		}
	}

	/// <summary>
	/// Return the unhashed subpackets of the signature.
	/// As unhashed signature subpackets are NOT covered by the signature, an attacker might inject false
	/// information after the fact, therefore only "self-authenticating" information from this area can
	/// be trusted.
	/// Self-authenticating information are for example the <see cref="IssuerKeyId"/>
	/// or <see cref="IssuerFingerprint"/>, whose authenticity can be confirmed by
	/// verifying the signature using the declared key.
	/// </summary>
	/// <value>unhashed signature subpackets</value>
	public virtual PgpSignatureSubpacketVector UnhashedSubPackets {
		get {
			return CreateSubpacketVector(sigPck.UnhashedSubPackets);
		}
	}

	private PgpSignatureSubpacketVector CreateSubpacketVector(SignatureSubpacket[] pcks) {
		if (pcks != null) {
			return new PgpSignatureSubpacketVector(pcks);
		}
		return null;
	}

	/// <summary>Return the salt of a v6 signature.</summary>
	/// <returns>salt</returns>
	internal virtual byte[] GetSalt() {
		return sigPck.GetSalt();
	}

	/// <summary>
	/// Return the cryptographic raw signature contained in the OpenPGP signature packet.
	/// The value is dependent on the signing algorithm.
	/// </summary>
	/// <value>cryptographic signature</value>
	/// <exception cref="PgpException"></exception>
	public virtual byte[] Signature {
		get {
			MPInteger[] sigValues = sigPck.GetSignature();
			byte[] signature;
			if (sigValues != null) {
				if (sigValues.Length == 1) {
					signature = BigIntegers.AsUnsignedByteArray(sigValues[0].Value);
				}
				else if (((int)KeyAlgorithm) == IPublicKeyAlgorithmTags.EddsaLegacy) {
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
				signature = sigPck.SignatureBytes;
			}
			return signature;
		}
	}

	/// <summary>Return the OpenPGP packet encoding of the signature.</summary>
	/// <returns>OpenPGP packet encoding</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual byte[] GetEncoded() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		this.Encode(bOut);
		return bOut.ToByteArray();
	}

	/// <summary>Return an encoding of the signature, with trust packets stripped out if forTransfer is true.</summary>
	/// <param name="forTransfer">if the purpose of encoding is to send key to other users.</param>
	/// <returns>a encoded byte array representing the key.</returns>
	/// <remarks>Throws <c>IOException</c> in case of encoding error.</remarks>
	public virtual byte[] GetEncoded(bool forTransfer) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		this.Encode(bOut, forTransfer);
		return bOut.ToByteArray();
	}

	/// <summary>
	/// Encode the signature to an OpenPGP packet stream.
	/// This method does not strip out any trust packets.
	/// </summary>
	/// <param name="outStream">packet stream</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream outStream) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		Encode(outStream_, false);
	}

	/// <summary>Encode the signature to outStream, with trust packets stripped out if forTransfer is true.</summary>
	/// <param name="outStream">stream to write the key encoding to.</param>
	/// <param name="forTransfer">if the purpose of encoding is to send key to other users.</param>
	/// <remarks>Throws <c>IOException</c> in case of encoding error.</remarks>
	public virtual void Encode(System.IO.Stream outStream, bool forTransfer) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		// Exportable signatures MUST NOT be exported if forTransfer==true
		if (forTransfer && ((HashedSubPackets != null && !HashedSubPackets.IsExportable) || (UnhashedSubPackets != null && !UnhashedSubPackets.IsExportable))) {
			return;
		}
		BcpgOutputStream @out = BcpgOutputStream.Wrap(outStream_);
		@out.WritePacket(sigPck);
		if (!forTransfer && trustPck != null) {
			@out.WritePacket(trustPck);
		}
	}

	/// <summary>
	/// Return true if the passed in signature type represents a certification, false if the signature type is not.
	/// </summary>
	/// <returns>true if signatureType is a certification, false otherwise.</returns>
	public static bool IsCertification(int signatureType) {
		return DefaultCertification == signatureType || NoCertification == signatureType || CasualCertification == signatureType || PositiveCertification == signatureType;
	}

	public static bool IsRevocation(int signatureType) {
		return KeyRevocation == signatureType || CertificationRevocation == signatureType || SubkeyRevocation == signatureType;
	}

	public virtual bool IsHardRevocation {
		get {
			if (!IsRevocation(SignatureType)) {
				return false;
				// no revocation
			}
			if (!HasSubpackets) {
				return true;
				// consider missing subpackets (and therefore missing reason) as hard revocation
			}
			// only consider reasons from the hashed packet area
			RevocationReason reason = HashedSubPackets != null ? HashedSubPackets.RevocationReason : null;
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
			return code != IRevocationReasonTags.KeySuperseded && code != IRevocationReasonTags.KeyRetired && code != IRevocationReasonTags.UserNoLongerValid;
		}
	}

	/// <summary>Return true, if the cryptographic signature encoding of the two signatures match.</summary>
	/// <param name="sig1">first signature</param>
	/// <param name="sig2">second signature</param>
	/// <returns>true if both signatures contain the same cryptographic signature</returns>
	public static bool IsSignatureEncodingEqual(PgpSignature sig1, PgpSignature sig2) {
		return Arrays.AreEqual(sig1.sigPck.SignatureBytes, sig2.sigPck.SignatureBytes);
	}

	/// <summary>
	/// Return true, if the two signatures are copies of the same signature, differing at most in their unhashed
	/// subpacket area. Unlike <see cref="PgpSignature.IsSignatureEncodingEqual"/> this also compares
	/// the version, the algorithms, the salt and everything the signature value is computed over (signature type
	/// and hashed subpackets, or for a version 3 signature its type, creation time and issuer key ID), so a copy
	/// whose hashed data was rewritten while the signature value was kept - which no longer verifies - is not
	/// mistaken for the original.
	/// </summary>
	/// <param name="sig1">first signature</param>
	/// <param name="sig2">second signature</param>
	/// <returns>true if both are copies of the same signature</returns>
	internal static bool IsSameSignature(PgpSignature sig1, PgpSignature sig2) {
		return (new PgpSignature.Identity(sig1)).Equals(new PgpSignature.Identity(sig2));
	}

	/// <summary>
	/// What two copies of the same signature have in common, as an index key: the test <c>isSameSignature</c>
	/// applies, with the signature value and trailer encoded once at construction, so that a merge can look a
	/// signature up in an index rather than compare it against every signature already held - each comparison
	/// re-encoding both - which made merging a certificate flooded with certifications quadratic.
	/// </summary>
	/// <remarks>
	/// The key is ordered rather than hashed: a merge never verifies a signature, so a flooded copy can give
	/// every certification the same signature value, and every field here is the copy's to choose, so no hash
	/// of them keeps a hash table's lookups out of its collision fallback. See <see cref="MergeOrder"/>.
	/// </remarks>
	internal sealed partial class Identity : Comparable<object> {
		internal readonly SignaturePacket m_packet;

		internal readonly byte[] m_trailer;

		internal readonly byte[] salt;

		internal readonly byte[] m_signatureBytes;

		internal Identity(PgpSignature signature) {
			this.m_packet = signature.sigPck;
			this.m_trailer = m_packet.SignatureTrailer;
			this.salt = m_packet.GetSalt();
			this.m_signatureBytes = m_packet.SignatureBytes;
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

	/// <summary>
	/// Join two copies of the same signature.
	/// As an entity might append additional information to an existing signatures unhashed subpacket area
	/// (e.g. an embedded <see cref="PgpSignature.ThirdPartyConfirmation"/> signature), an implementation might want to
	/// join an existing instance of a signature with an updated copy, e.g. retrieved from a key server.
	/// This method merges both signature instances by joining unhashed subpackets. The two must be copies of the
	/// same signature, differing at most in their unhashed subpacket area.
	/// </summary>
	/// <param name="sig1">first signature</param>
	/// <param name="sig2">second signature</param>
	/// <returns>merged signature</returns>
	/// <exception cref="PgpException"></exception>
	public static PgpSignature Join(PgpSignature sig1, PgpSignature sig2) {
		if (!IsSameSignature(sig1, sig2)) {
			throw new System.ArgumentException("These are different signatures.");
		}
		if (sig1.Version < SignaturePacket.Version4) {
			// Version 2/3 signatures have no subpackets, so don't need to get merged.
			return sig1;
		}
		// merge unhashed subpackets
		SignatureSubpacket[] sig1Unhashed = sig1.UnhashedSubPackets.packets;
		SignatureSubpacket[] sig2Unhashed = sig2.UnhashedSubPackets.packets;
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
