namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using ArmoredOutputStream = Org.BouncyCastle.Bcpg.ArmoredOutputStream;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using MalformedOpenPgpSignatureException = Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception.MalformedOpenPgpSignatureException;
using NotationData = Org.BouncyCastle.Bcpg.Sig.NotationData;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using PgpOnePassSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpOnePassSignature;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureException = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureException;
using PgpSignatureSubpacketVector = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketVector;
using SignaturePacket = Org.BouncyCastle.Bcpg.SignaturePacket;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using UtcUtil = Org.BouncyCastle.Bcpg.OpenPgp.Api.Util.UtcUtil;

/*
 * An OpenPGP signature.
 * This is a wrapper around {@link PGPSignature} which tracks the verification state of the signature.
 */
public abstract partial class OpenPgpSignature {
	protected internal readonly PgpSignature signature;

	protected internal readonly OpenPgpCertificate.OpenPgpComponentKey issuer;

	protected internal bool isTested = false;

	protected internal bool isCorrect = false;

	/*
	 * Create an {@link OpenPGPSignature}.
	 *
	 * @param signature signature
	 * @param issuer issuer subkey
	 */
	public OpenPgpSignature(PgpSignature signature, OpenPgpCertificate.OpenPgpComponentKey issuer) {
		this.signature = signature;
		this.issuer = issuer;
	}

	/*
	 * Return the {@link PGPSignature}.
	 *
	 * @return signature
	 */
	public virtual PgpSignature GetSignature() {
		return signature;
	}

	/*
	 * Return the {@link OpenPGPCertificate.OpenPGPComponentKey} subkey that issued this signature.
	 * This method might return null, if the issuer certificate is not available.
	 *
	 * @return issuer subkey or null
	 */
	public virtual OpenPgpCertificate.OpenPgpComponentKey GetIssuer() {
		return issuer;
	}

	/*
	 * Return the {@link OpenPGPCertificate} that contains the subkey that issued this signature.
	 * This method might return null if the issuer certificate is not available
	 *
	 * @return issuer certificate or null
	 */
	public virtual OpenPgpCertificate GetIssuerCertificate() {
		return issuer != null ? issuer.GetCertificate() : null;
	}

	/*
	 * Return a {@link List} of possible {@link KeyIdentifier} candidates.
	 *
	 * @return key identifier candidates
	 */
	public virtual List<KeyIdentifier> GetKeyIdentifiers() {
		return signature.GetKeyIdentifiers();
	}

	/*
	 * Return the most expressive {@link KeyIdentifier} from available candidates.
	 *
	 * @return most expressive key identifier
	 */
	public virtual KeyIdentifier GetKeyIdentifier() {
		List<KeyIdentifier> identifiers = GetKeyIdentifiers();
		return GetMostExpressiveIdentifier(identifiers);
	}

	/*
	 * Return the most expressive issuer {@link KeyIdentifier}.
	 * Due to historic reasons, signatures MAY contain more than one issuer packet, which might contain inconsistent
	 * information (issuer key-ids / issuer fingerprints).
	 * Throw wildcards (anonymous issuers) into the mix, and it becomes apparent, that there needs to be a way to
	 * select the "best" issuer identifier.
	 * If there are more than one issuer packet, this method returns the most expressive (prefer fingerprints over
	 * key-ids, prefer non-wildcard over wildcard) and returns that.
	 *
	 * @param identifiers list of available identifiers
	 * @return the best identifier
	 */
	public static KeyIdentifier GetMostExpressiveIdentifier(List<KeyIdentifier> identifiers) {
		if (identifiers.IsEmpty()) {
			// none
			return null;
		}
		if (identifiers.Size() == 1) {
			// single
			return identifiers.Get(0);
		}
		// Find most expressive identifier
		for (Iterator<object> it = identifiers.Iterator(); it.HasNext(); ) {
			KeyIdentifier identifier = (KeyIdentifier)it.Next();
			// non-wildcard and has fingerprint
			if (!identifier.IsWildcard() && identifier.GetFingerprint() != null) {
				return identifier;
			}
		}
		// Find non-wildcard identifier
		for (Iterator<object> it = identifiers.Iterator(); it.HasNext(); ) {
			KeyIdentifier identifier = (KeyIdentifier)it.Next();
			// non-wildcard (and no fingerprint)
			if (!identifier.IsWildcard()) {
				return identifier;
			}
		}
		// else return first identifier
		return identifiers.Get(0);
	}

	/*
	 * Return true, if this signature has been tested and is correct.
	 *
	 * @return true if the signature is tested and is correct, false otherwise
	 */
	public virtual bool IsTestedCorrect() {
		return isTested && isCorrect;
	}

	/*
	 * Return the creation time of the signature.
	 *
	 * @return signature creation time
	 */
	public virtual Date GetCreationTime() {
		return Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime);
	}

	/*
	 * Return the expiration time of the signature.
	 * If no expiration time was included (or if the signature was explicitly marked as non-expiring),
	 * return null, otherwise return the time of expiration.
	 * The signature is no longer valid, once the expiration time is exceeded.
	 *
	 * @return expiration time
	 */
	public virtual Date GetExpirationTime() {
		PgpSignatureSubpacketVector hashed = signature.GetHashedSubPackets();
		if (hashed == null) {
			// v3 sigs have no expiration
			return null;
		}
		long exp = hashed.GetSignatureExpirationTime();
		if (exp < 0) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Negative expiration time");
		}
		if (exp == 0L) {
			// Explicit or implicit no expiration
			return null;
		}
		return new Date(GetCreationTime().GetTime() + 1000 * exp);
	}

	/*
	 * Return true, if the signature is not a hard revocation, and if the evaluation time falls into the period
	 * between signature creation time and expiration or revocation.
	 *
	 * @param evaluationTime time for which you want to determine effectiveness of the signature
	 * @return true if the signature is effective at the given evaluation time
	 */
	public virtual bool IsEffectiveAt(Date evaluationTime) {
		if (IsHardRevocation()) {
			// hard revocation is valid at all times
			return true;
		}
		// creation <= eval < expiration
		Date creation = GetCreationTime();
		Date expiration = GetExpirationTime();
		return !evaluationTime.Before(creation) && (expiration == null || evaluationTime.Before(expiration));
	}

	/*
	 * Return true, if this signature is a hard revocation.
	 * Contrary to soft revocations (the key / signature / user-id was gracefully retired), a hard revocation
	 * has a serious reason, like key compromise, or no reason at all.
	 * Hard revocations invalidate the key / signature / user-id retroactively, while soft revocations only
	 * invalidate from the time of revocation signature creation onwards.
	 *
	 * @return true if the signature is a hard revocation
	 */
	public virtual bool IsHardRevocation() {
		return signature.IsHardRevocation();
	}

	/*
	 * Return true, if this signature is a certification.
	 * Certification signatures are used to bind user-ids to a key.
	 *
	 * @return true if the signature is a certification
	 */
	public virtual bool IsCertification() {
		return signature.IsCertification();
	}

	/*
	 * Check certain requirements for OpenPGP signatures.
	 *
	 * @param issuer signature issuer
	 * @throws MalformedOpenPGPSignatureException if the signature is malformed
	 */
	internal virtual void Sanitize(OpenPgpCertificate.OpenPgpComponentKey issuer, IOpenPgpPolicy policy) {
		if (!policy.IsAcceptablePublicKey(issuer.GetPGPPublicKey())) {
			throw new PgpSignatureException("Unacceptable issuer key.");
		}
		if (!policy.HasAcceptableSignatureHashAlgorithm(signature)) {
			throw new PgpSignatureException("Unacceptable hash algorithm: " + ((int)signature.HashAlgorithm));
		}
		if (signature.Version < SignaturePacket.Version4) {
			if (Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime).Before(issuer.GetCreationTime())) {
				throw new MalformedOpenPgpSignatureException(this, "Signature predates issuer key creation time.");
			}
			return;
		}
		PgpSignatureSubpacketVector hashed = signature.GetHashedSubPackets();
		if (hashed == null) {
			throw new MalformedOpenPgpSignatureException(this, "Missing hashed signature subpacket area.");
		}
		PgpSignatureSubpacketVector unhashed = signature.GetUnhashedSubPackets();
		if (Org.BouncyCastle.Sharpen.NetTypes.ToDate(hashed.GetSignatureCreationTime()) == null) {
			// Signatures MUST have hashed creation time subpacket
			throw new MalformedOpenPgpSignatureException(this, "Signature does not have a hashed SignatureCreationTime subpacket.");
		}
		if (Org.BouncyCastle.Sharpen.NetTypes.ToDate(hashed.GetSignatureCreationTime()).Before(issuer.GetCreationTime())) {
			throw new MalformedOpenPgpSignatureException(this, "Signature predates issuer key creation time.");
		}
		NotationData[] notations = hashed.GetNotationDataOccurrences();
		for (int i = 0; i < notations.Length; i++) {
			NotationData notation = notations[i];
			if (notation.IsCritical()) {
				throw new MalformedOpenPgpSignatureException(this, "Critical unknown NotationData encountered: " + notation.GetNotationName());
			}
		}
		SignatureSubpacket[] signatureSubpackets = hashed.ToArray();
		for (int i = 0; i != signatureSubpackets.Length; i++) {
			SignatureSubpacket unknownSubpacket = signatureSubpackets[i];
			// SignatureSubpacketInputStream returns unknown subpackets as SignatureSubpacket
			if (unknownSubpacket.IsCritical() && ((object)unknownSubpacket).GetType().Equals(typeof(SignatureSubpacket))) {
				throw new MalformedOpenPgpSignatureException(this, "Critical hashed unknown SignatureSubpacket encountered: " + unknownSubpacket.GetType());
			}
		}
		switch (signature.Version) {
		case SignaturePacket.Version4:
		case SignaturePacket.Version5:
			if (hashed.GetIssuerFingerprint() == null && unhashed.GetIssuerFingerprint() == null && hashed.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ISSUER_KEY_ID)) == null && unhashed.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ISSUER_KEY_ID)) == null) {
				int type = signature.SignatureType;
				if (type != PgpSignature.SubkeyBinding && type != PgpSignature.PrimaryKeyBinding) {
					throw new MalformedOpenPgpSignatureException(this, "Missing IssuerKeyID and IssuerFingerprint subpacket.");
				}
			}
			break;
		case SignaturePacket.Version6:
			if (hashed.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ISSUER_KEY_ID)) != null) {
				throw new MalformedOpenPgpSignatureException(this, "v6 signature MUST NOT contain IssuerKeyID subpacket.");
			}
			if (hashed.GetIssuerFingerprint() == null && unhashed.GetIssuerFingerprint() == null) {
				throw new MalformedOpenPgpSignatureException(this, "v6 signature MUST contain IssuerFingerprint subpacket.");
			}
			break;
		default:
			break;
		}
	}

	/*
	 * Return true, if this signature is a revocation, false otherwise.
	 * @return true if signature is revocation
	 */
	public virtual bool IsRevocation() {
		return PgpSignature.IsRevocation(signature.SignatureType);
	}

	public override string ToString() {
		string issuerInfo = GetIssuerDisplay();
		string period = UtcUtil.Format(GetCreationTime()) + (GetExpirationTime() == null ? "" : ">" + UtcUtil.Format(GetExpirationTime()));
		string validity = isTested ? (isCorrect ? "\u2713" : "\u2717") : "\u2753";
		// -DM Hex.toHexString
		return GetType() + (signature.IsHardRevocation() ? "(hard)" : "") + " " + Hex.ToHexString(signature.GetDigestPrefix()) + " " + issuerInfo + " -> " + GetTargetDisplay() + " (" + period + ") " + validity;
	}

	protected virtual string GetIssuerDisplay() {
		if (issuer != null) {
			return issuer.ToString();
		}
		KeyIdentifier issuerIdentifier = GetKeyIdentifier();
		if (issuerIdentifier == null) {
			return "External[unknown]";
		}
		if (issuerIdentifier.IsWildcard()) {
			return "Anonymous";
		}
		return "External[" + Long.ToHexString(issuerIdentifier.GetKeyId()).ToUpperCase(Locale.GetDefault()) + "]";
	}

	protected abstract string GetTargetDisplay();

	protected virtual string GetType() {
		switch (signature.SignatureType) {
		case PgpSignature.BinaryDocument:
			return "BINARY_DOCUMENT";
		case PgpSignature.CanonicalTextDocument:
			return "CANONICAL_TEXT_DOCUMENT";
		case PgpSignature.StandAlone:
			return "STANDALONE";
		case PgpSignature.DefaultCertification:
			return "DEFAULT_CERTIFICATION";
		case PgpSignature.NoCertification:
			return "NO_CERTIFICATION";
		case PgpSignature.CasualCertification:
			return "CASUAL_CERTIFICATION";
		case PgpSignature.PositiveCertification:
			return "POSITIVE_CERTIFICATION";
		case PgpSignature.SubkeyBinding:
			return "SUBKEY_BINDING";
		case PgpSignature.PrimaryKeyBinding:
			return "PRIMARYKEY_BINDING";
		case PgpSignature.DirectKey:
			return "DIRECT_KEY";
		case PgpSignature.KeyRevocation:
			return "KEY_REVOCATION";
		case PgpSignature.SubkeyRevocation:
			return "SUBKEY_REVOCATION";
		case PgpSignature.CertificationRevocation:
			return "CERTIFICATION_REVOCATION";
		case PgpSignature.Timestamp:
			return "TIMESTAMP";
		case PgpSignature.ThirdPartyConfirmation:
			return "THIRD_PARTY_CONFIRMATION";
		default:
			return "UNKNOWN (" + signature.SignatureType + ")";
		}
	}

	/*
	 * Return an ASCII armored String representation of the signature.
	 * If the signature contains issuer information, the fingerprint or key-id of the issuer will be added
	 * to the ASCII armor as a comment header.
	 *
	 * @return ASCII armored signature
	 * @throws IOException if the signature cannot be encoded
	 */
	public virtual string ToAsciiArmoredString() {
		return ToAsciiArmoredString(PacketFormat.Roundtrip);
	}

	/*
	 * Return an ASCII armored String representation of the signature.
	 * If the signature contains issuer information, the fingerprint or key-id of the issuer will be added
	 * to the ASCII armor as a comment header.
	 *
	 * @param packetFormat decide, which packet format to use when encoding the signature
	 * @return ASCII armored signature
	 * @throws IOException if the signature cannot be encoded
	 */
	public virtual string ToAsciiArmoredString(PacketFormat packetFormat) {
		ArmoredOutputStream.Builder armorBuilder = ArmoredOutputStream.DoBuilder().ClearHeaders();
		if (GetKeyIdentifier() != null) {
			armorBuilder.AddSplitMultilineComment(GetKeyIdentifier().ToPrettyPrint());
		}
		return ToAsciiArmoredString(packetFormat, armorBuilder);
	}

	/*
	 * Return an ASCII armored String representation of the signature.
	 * The ASCII armor can be configured using the passed {@link ArmoredOutputStream.Builder}.
	 *
	 * @param packetFormat decide, which packet format to use when encoding the signature
	 * @param armorBuilder builder for the ASCII armored output stream
	 * @return ASCII armored signature
	 * @throws IOException if the signature cannot be encoded
	 */
	public virtual string ToAsciiArmoredString(PacketFormat packetFormat, ArmoredOutputStream.Builder armorBuilder) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		ArmoredOutputStream aOut = armorBuilder.Build(bOut);
		aOut.Write(GetEncoded(packetFormat));
		aOut.Close();
		return bOut.ToString();
	}

	/*
	 * Return the binary encoding of the signature.
	 *
	 * @return binary encoding
	 * @throws IOException if the signature cannot be encoded
	 */
	public virtual byte[] GetEncoded() {
		return GetEncoded(PacketFormat.Roundtrip);
	}

	/*
	 * Return the binary encoding of the signature.
	 *
	 * @param packetFormat decide, which packet format to use when encoding the signature
	 * @return binary encoding
	 * @throws IOException if the signature cannot be encoded
	 */
	public virtual byte[] GetEncoded(PacketFormat packetFormat) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, packetFormat);
		signature.Encode(pOut);
		pOut.Close();
		return bOut.ToByteArray();
	}

	/*
	 * {@link SignatureSubpacket} and the {@link OpenPGPSignature} that contains it.
	 */
	public sealed partial class OpenPgpSignatureSubpacket {
		internal readonly SignatureSubpacket subpacket;

		internal readonly OpenPgpSignature signature;

		internal readonly bool hashed;

		internal OpenPgpSignatureSubpacket(SignatureSubpacket subpacket, OpenPgpSignature signature, bool hashed) {
			this.signature = signature;
			this.subpacket = subpacket;
			this.hashed = hashed;
		}

		/*
		 * Create a {@link OpenPGPSignatureSubpacket} contained in the hashed area of an {@link OpenPGPSignature}.
		 *
		 * @param subpacket subpacket
		 * @param signature the signature containing the subpacket
		 * @return OpenPGPSignatureSubpacket
		 */
		public static OpenPgpSignature.OpenPgpSignatureSubpacket Hashed(SignatureSubpacket subpacket, OpenPgpSignature signature) {
			return new OpenPgpSignature.OpenPgpSignatureSubpacket(subpacket, signature, true);
		}

		/*
		 * Create a {@link OpenPGPSignatureSubpacket} contained in the unhashed area of an {@link OpenPGPSignature}.
		 *
		 * @param subpacket subpacket
		 * @param signature the signature containing the subpacket
		 * @return OpenPGPSignatureSubpacket
		 */
		public static OpenPgpSignature.OpenPgpSignatureSubpacket Unhashed(SignatureSubpacket subpacket, OpenPgpSignature signature) {
			return new OpenPgpSignature.OpenPgpSignatureSubpacket(subpacket, signature, false);
		}

		/*
		 * Return the {@link OpenPGPSignature} that contains the {@link SignatureSubpacket}.
		 * @return signature
		 */
		public OpenPgpSignature GetSignature() {
			return signature;
		}

		/*
		 * Return the {@link SignatureSubpacket} itself.
		 * @return
		 */
		public SignatureSubpacket GetSubpacket() {
			return subpacket;
		}

		/*
		 * Return <pre>true</pre> if the subpacket is contained in the hashed area of the {@link OpenPGPSignature},
		 * false otherwise.
		 * @return true if the subpacket is hashed, false if it is unhashed
		 */
		public bool IsHashed() {
			return hashed;
		}
	}

	/*
	 * An {@link OpenPGPSignature} made over a binary or textual document (e.g. a message).
	 * Also known as a Data Signature.
	 * An {@link OpenPGPDocumentSignature} CANNOT live on a {@link OpenPGPCertificate}.
	 */
	public partial class OpenPgpDocumentSignature : OpenPgpSignature {
		protected readonly OpenPgpSignature.OpenPgpDocumentSignature attestedSignature;

		/*
		 * Create a document signature of level 0 (signature is made directly over the document).
		 *
		 * @param signature signature
		 * @param issuer public issuer-signing-key-component (or null if not available)
		 */
		public OpenPgpDocumentSignature(PgpSignature signature, OpenPgpCertificate.OpenPgpComponentKey issuer) : base(signature, issuer) {
			this.attestedSignature = null;
		}

		/*
		 * Create a document signature of level greater than 0 (signature is made as an attestation over
		 * other signature(s) + document).
		 * If the attested signature is itself an attestation, it will recursively contain its attested signature.
		 *
		 * @param signature attestation signature
		 * @param issuer public issuer signing-key-component (or null if not available)
		 * @param attestedSignature the attested signature
		 */
		public OpenPgpDocumentSignature(PgpSignature signature, OpenPgpCertificate.OpenPgpComponentKey issuer, OpenPgpSignature.OpenPgpDocumentSignature attestedSignature) : base(signature, issuer) {
			this.attestedSignature = attestedSignature;
		}

		protected override string GetTargetDisplay() {
			return "<document>";
		}

		/*
		 * Return the signature attestation level of this signature.
		 * If this signature was created directly over a document, this method returns 0.
		 * A level greater than 0 indicates that the signature is an attestation over at least one other signature.
		 *
		 * @return signature attestation level
		 */
		public virtual int GetSignatureLevel() {
			if (attestedSignature == null) {
				return 0;
				// signature over data
			}
			else {
				return 1 + attestedSignature.GetSignatureLevel();
			}
		}

		/*
		 * Return the attested signature (or null if this is not an attestation signature).
		 *
		 * @return attested signature or null
		 */
		public virtual OpenPgpSignature.OpenPgpDocumentSignature GetAttestedSignature() {
			return attestedSignature;
		}

		/*
		 * Verify the correctness of an inline signature by evaluating the corresponding {@link PGPOnePassSignature}.
		 *
		 * @param ops one-pass-signature packet
		 * @return true if the signature is correct, false otherwise
		 * @throws PGPException if the signature cannot be verified
		 */
		public virtual bool Verify(PgpOnePassSignature ops) {
			isTested = true;
			// the one-pass signature packet announces the type of its signature packet (RFC9580, section 5.4)
			if (ops.SignatureType != signature.SignatureType) {
				isCorrect = false;
				return false;
			}
			isCorrect = ops.Verify(signature);
			return isCorrect;
		}

		/*
		 * Verify the correctness of a prefixed-signature.
		 *
		 * @return true if the signature is correct, false otherwise
		 * @throws PGPException if the signature cannot be verified
		 */
		public virtual bool Verify() {
			isTested = true;
			isCorrect = signature.Verify();
			return isCorrect;
		}

		/*
		 * Return true, if the signature is valid at this moment.
		 * A valid signature is a binary or text document signature which is effective, correct and was issued by a valid signing key.
		 *
		 * @return true if the signature is valid now.
		 */
		public virtual bool IsValid() {
			return IsValid(OpenPgpImplementation.GetInstance().Policy());
		}

		/*
		 * Return true, if the signature is valid at this moment using the given policy.
		 * A valid signature is a binary or text document signature which is effective, correct and was issued by a valid signing key.
		 *
		 * @param policy policy
		 * @return true if the signature is valid now.
		 */
		public virtual bool IsValid(IOpenPgpPolicy policy) {
			return IsValidAt(GetCreationTime(), policy);
		}

		/*
		 * Return true, if th signature is valid at the given date.
		 * A valid signature is a binary or text document signature which is effective, correct and was issued by a valid signing key.
		 *
		 * @param date evaluation time
		 * @return true if the signature is valid at the given date
		 * @throws IllegalStateException if the signature has not yet been tested using a <pre>verify()</pre> method.
		 */
		public virtual bool IsValidAt(Date date) {
			return IsValidAt(date, OpenPgpImplementation.GetInstance().Policy());
		}

		/*
		 * Return true, if th signature is valid at the given date using the given policy.
		 * A valid signature is a binary or text document signature which is effective, correct and was issued by a valid signing key.
		 *
		 * @param date evaluation time
		 * @param policy policy
		 * @return true if the signature is valid at the given date
		 * @throws IllegalStateException if the signature has not yet been tested using a <pre>verify()</pre> method.
		 */
		public virtual bool IsValidAt(Date date, IOpenPgpPolicy policy) {
			if (!isTested) {
				throw new System.InvalidOperationException("Signature has not yet been verified.");
			}
			if (!IsTestedCorrect()) {
				return false;
			}
			// only a binary or text signature is made over a document (RFC9580, section 5.2.1)
			int type = signature.SignatureType;
			if (type != PgpSignature.BinaryDocument && type != PgpSignature.CanonicalTextDocument) {
				return false;
			}
			Sanitize(issuer, policy);
			// effectiveness covers the signature's own Signature Expiration Time (RFC9580, section 5.2.3.18)
			return IsEffectiveAt(date) && issuer.GetCertificate().GetPrimaryKey().IsBoundAt(date) && issuer.IsBoundAt(date) && issuer.IsSigningKey(date);
		}

		/*
		 * Check, if the creation time of the signature is within the interval
		 * <pre>notBefore &lt;= creationTime &lt;= notAfter</pre>
		 *
		 * @param notBefore earliest accepted creation time
		 * @param notAfter latest accepted creation time
		 * @return true if sig was created in bounds, false otherwise
		 */
		public virtual bool CreatedInBounds(Date notBefore, Date notAfter) {
			return !GetCreationTime().Before(notBefore) && !GetCreationTime().After(notAfter);
		}
	}
}
