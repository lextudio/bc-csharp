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
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpOnePassSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpOnePassSignature;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureException = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureException;
using PgpSignatureSubpacketVector = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketVector;
using SignaturePacket = Org.BouncyCastle.Bcpg.SignaturePacket;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using UtcUtil = Org.BouncyCastle.Bcpg.OpenPgp.Api.Util.UtcUtil;

/// <summary>
/// An OpenPGP signature.
/// This is a wrapper around <see cref="PgpSignature"/> which tracks the verification state of the signature.
/// </summary>
public abstract partial class OpenPgpSignature {
	protected internal readonly PgpSignature signature;

	protected internal readonly OpenPgpCertificate.OpenPgpComponentKey issuer;

	protected internal bool isTested = false;

	protected internal bool isCorrect = false;

	/// <summary>Create an <see cref="OpenPgpSignature"/>.</summary>
	/// <param name="signature">signature</param>
	/// <param name="issuer">issuer subkey</param>
	public OpenPgpSignature(PgpSignature signature, OpenPgpCertificate.OpenPgpComponentKey issuer) {
		this.signature = signature;
		this.issuer = issuer;
	}

	/// <summary>Return the <see cref="PgpSignature"/>.</summary>
	/// <value>signature</value>
	public virtual PgpSignature Signature {
		get {
			return signature;
		}
	}

	/// <summary>
	/// Return the <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> subkey that issued this signature.
	/// This method might return null, if the issuer certificate is not available.
	/// </summary>
	/// <value>issuer subkey or null</value>
	public virtual OpenPgpCertificate.OpenPgpComponentKey Issuer {
		get {
			return issuer;
		}
	}

	/// <summary>
	/// Return the <see cref="OpenPgpCertificate"/> that contains the subkey that issued this signature.
	/// This method might return null if the issuer certificate is not available
	/// </summary>
	/// <value>issuer certificate or null</value>
	public virtual OpenPgpCertificate IssuerCertificate {
		get {
			return issuer != null ? issuer.Certificate : null;
		}
	}

	/// <summary>Return a <c>List</c> of possible <see cref="KeyIdentifier"/> candidates.</summary>
	/// <value>key identifier candidates</value>
	public virtual List<KeyIdentifier> KeyIdentifiers {
		get {
			return signature.KeyIdentifiers;
		}
	}

	/// <summary>Return the most expressive <see cref="KeyIdentifier"/> from available candidates.</summary>
	/// <value>most expressive key identifier</value>
	public virtual KeyIdentifier KeyIdentifier {
		get {
			List<KeyIdentifier> identifiers = KeyIdentifiers;
			return GetMostExpressiveIdentifier(identifiers);
		}
	}

	/// <summary>
	/// Return the most expressive issuer <see cref="KeyIdentifier"/>.
	/// Due to historic reasons, signatures MAY contain more than one issuer packet, which might contain inconsistent
	/// information (issuer key-ids / issuer fingerprints).
	/// Throw wildcards (anonymous issuers) into the mix, and it becomes apparent, that there needs to be a way to
	/// select the "best" issuer identifier.
	/// If there are more than one issuer packet, this method returns the most expressive (prefer fingerprints over
	/// key-ids, prefer non-wildcard over wildcard) and returns that.
	/// </summary>
	/// <param name="identifiers">list of available identifiers</param>
	/// <returns>the best identifier</returns>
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
			if (!identifier.IsWildcard && identifier.Fingerprint != null) {
				return identifier;
			}
		}
		// Find non-wildcard identifier
		for (Iterator<object> it = identifiers.Iterator(); it.HasNext(); ) {
			KeyIdentifier identifier = (KeyIdentifier)it.Next();
			// non-wildcard (and no fingerprint)
			if (!identifier.IsWildcard) {
				return identifier;
			}
		}
		// else return first identifier
		return identifiers.Get(0);
	}

	/// <summary>Return true, if this signature has been tested and is correct.</summary>
	/// <value>true if the signature is tested and is correct, false otherwise</value>
	public virtual bool IsTestedCorrect {
		get {
			return isTested && isCorrect;
		}
	}

	/// <summary>Return the creation time of the signature.</summary>
	/// <value>signature creation time</value>
	public virtual Date CreationTime {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime);
		}
	}

	/// <summary>
	/// Return the expiration time of the signature.
	/// If no expiration time was included (or if the signature was explicitly marked as non-expiring),
	/// return null, otherwise return the time of expiration.
	/// The signature is no longer valid, once the expiration time is exceeded.
	/// </summary>
	/// <value>expiration time</value>
	public virtual Date ExpirationTime {
		get {
			PgpSignatureSubpacketVector hashed = signature.HashedSubPackets;
			if (hashed == null) {
				// v3 sigs have no expiration
				return null;
			}
			long exp = hashed.SignatureExpirationTime;
			if (exp < 0) {
				throw new Org.BouncyCastle.Sharpen.RuntimeException("Negative expiration time");
			}
			if (exp == 0L) {
				// Explicit or implicit no expiration
				return null;
			}
			return new Date(CreationTime.GetTime() + 1000 * exp);
		}
	}

	/// <summary>
	/// Return true, if the signature is not a hard revocation, and if the evaluation time falls into the period
	/// between signature creation time and expiration or revocation.
	/// </summary>
	/// <param name="evaluationTime">time for which you want to determine effectiveness of the signature</param>
	/// <returns>true if the signature is effective at the given evaluation time</returns>
	public virtual bool IsEffectiveAt(Date evaluationTime) {
		if (this.IsHardRevocation) {
			// hard revocation is valid at all times
			return true;
		}
		// creation <= eval < expiration
		Date creation = CreationTime;
		Date expiration = ExpirationTime;
		return !evaluationTime.Before(creation) && (expiration == null || evaluationTime.Before(expiration));
	}

	/// <summary>
	/// Return true, if this signature is a hard revocation.
	/// Contrary to soft revocations (the key / signature / user-id was gracefully retired), a hard revocation
	/// has a serious reason, like key compromise, or no reason at all.
	/// Hard revocations invalidate the key / signature / user-id retroactively, while soft revocations only
	/// invalidate from the time of revocation signature creation onwards.
	/// </summary>
	/// <value>true if the signature is a hard revocation</value>
	public virtual bool IsHardRevocation {
		get {
			return signature.IsHardRevocation;
		}
	}

	/// <summary>
	/// Return true, if this signature is a certification.
	/// Certification signatures are used to bind user-ids to a key.
	/// </summary>
	/// <value>true if the signature is a certification</value>
	public virtual bool IsCertification {
		get {
			return signature.IsCertification();
		}
	}

	/// <summary>Check certain requirements for OpenPGP signatures.</summary>
	/// <param name="issuer">signature issuer</param>
	/// <exception cref="MalformedOpenPgpSignatureException">if the signature is malformed</exception>
	internal virtual void Sanitize(OpenPgpCertificate.OpenPgpComponentKey issuer, IOpenPgpPolicy policy) {
		if (!policy.IsAcceptablePublicKey(issuer.PGPPublicKey)) {
			throw new PgpSignatureException("Unacceptable issuer key.");
		}
		if (!policy.HasAcceptableSignatureHashAlgorithm(signature)) {
			throw new PgpSignatureException("Unacceptable hash algorithm: " + ((int)signature.HashAlgorithm));
		}
		if (signature.Version < SignaturePacket.Version4) {
			if (Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime).Before(issuer.CreationTime)) {
				throw new MalformedOpenPgpSignatureException(this, "Signature predates issuer key creation time.");
			}
			return;
		}
		PgpSignatureSubpacketVector hashed = signature.HashedSubPackets;
		if (hashed == null) {
			throw new MalformedOpenPgpSignatureException(this, "Missing hashed signature subpacket area.");
		}
		PgpSignatureSubpacketVector unhashed = signature.UnhashedSubPackets;
		if (Org.BouncyCastle.Sharpen.NetTypes.ToDate(hashed.SignatureCreationTime) == null) {
			// Signatures MUST have hashed creation time subpacket
			throw new MalformedOpenPgpSignatureException(this, "Signature does not have a hashed SignatureCreationTime subpacket.");
		}
		if (Org.BouncyCastle.Sharpen.NetTypes.ToDate(hashed.SignatureCreationTime).Before(issuer.CreationTime)) {
			throw new MalformedOpenPgpSignatureException(this, "Signature predates issuer key creation time.");
		}
		NotationData[] notations = hashed.NotationDataOccurrences;
		for (int i = 0; i < notations.Length; i++) {
			NotationData notation = notations[i];
			if (notation.IsCritical) {
				throw new MalformedOpenPgpSignatureException(this, "Critical unknown NotationData encountered: " + notation.NotationName);
			}
		}
		SignatureSubpacket[] signatureSubpackets = hashed.ToArray();
		for (int i = 0; i != signatureSubpackets.Length; i++) {
			SignatureSubpacket unknownSubpacket = signatureSubpackets[i];
			// SignatureSubpacketInputStream returns unknown subpackets as SignatureSubpacket
			if (unknownSubpacket.IsCritical && ((object)unknownSubpacket).GetType().Equals(typeof(SignatureSubpacket))) {
				throw new MalformedOpenPgpSignatureException(this, "Critical hashed unknown SignatureSubpacket encountered: " + unknownSubpacket.GetType());
			}
		}
		switch (signature.Version) {
		case SignaturePacket.Version4:
		case SignaturePacket.Version5:
			if (hashed.IssuerFingerprint == null && unhashed.IssuerFingerprint == null && hashed.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.IssuerKeyId)) == null && unhashed.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.IssuerKeyId)) == null) {
				int type = signature.SignatureType;
				if (type != PgpSignature.SubkeyBinding && type != PgpSignature.PrimaryKeyBinding) {
					throw new MalformedOpenPgpSignatureException(this, "Missing IssuerKeyID and IssuerFingerprint subpacket.");
				}
			}
			break;
		case SignaturePacket.Version6:
			if (hashed.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.IssuerKeyId)) != null) {
				throw new MalformedOpenPgpSignatureException(this, "v6 signature MUST NOT contain IssuerKeyID subpacket.");
			}
			if (hashed.IssuerFingerprint == null && unhashed.IssuerFingerprint == null) {
				throw new MalformedOpenPgpSignatureException(this, "v6 signature MUST contain IssuerFingerprint subpacket.");
			}
			break;
		default:
			break;
		}
	}

	/// <summary>Return true, if this signature is a revocation, false otherwise.</summary>
	/// <value>true if signature is revocation</value>
	public virtual bool IsRevocation {
		get {
			return PgpSignature.IsRevocation(signature.SignatureType);
		}
	}

	public override string ToString() {
		string issuerInfo = IssuerDisplay;
		string period = UtcUtil.Format(CreationTime) + (ExpirationTime == null ? "" : ">" + UtcUtil.Format(ExpirationTime));
		string validity = isTested ? (isCorrect ? "\u2713" : "\u2717") : "\u2753";
		// -DM Hex.toHexString
		return GetType() + (signature.IsHardRevocation ? "(hard)" : "") + " " + Hex.ToHexString(signature.DigestPrefix) + " " + issuerInfo + " -> " + TargetDisplay + " (" + period + ") " + validity;
	}

	protected virtual string IssuerDisplay {
		get {
			if (issuer != null) {
				return issuer.ToString();
			}
			KeyIdentifier issuerIdentifier = this.KeyIdentifier;
			if (issuerIdentifier == null) {
				return "External[unknown]";
			}
			if (issuerIdentifier.IsWildcard) {
				return "Anonymous";
			}
			return "External[" + Long.ToHexString(issuerIdentifier.KeyId).ToUpperCase(Locale.GetDefault()) + "]";
		}
	}

	protected abstract string TargetDisplay { get; }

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

	/// <summary>
	/// Return an ASCII armored String representation of the signature.
	/// If the signature contains issuer information, the fingerprint or key-id of the issuer will be added
	/// to the ASCII armor as a comment header.
	/// </summary>
	/// <returns>ASCII armored signature</returns>
	/// <remarks>Throws <c>IOException</c> if the signature cannot be encoded</remarks>
	public virtual string ToAsciiArmoredString() {
		return ToAsciiArmoredString(PacketFormat.Roundtrip);
	}

	/// <summary>
	/// Return an ASCII armored String representation of the signature.
	/// If the signature contains issuer information, the fingerprint or key-id of the issuer will be added
	/// to the ASCII armor as a comment header.
	/// </summary>
	/// <param name="packetFormat">decide, which packet format to use when encoding the signature</param>
	/// <returns>ASCII armored signature</returns>
	/// <remarks>Throws <c>IOException</c> if the signature cannot be encoded</remarks>
	public virtual string ToAsciiArmoredString(PacketFormat packetFormat) {
		ArmoredOutputStream.Builder armorBuilder = ArmoredOutputStream.DoBuilder().ClearHeaders();
		if (this.KeyIdentifier != null) {
			armorBuilder.AddSplitMultilineComment(this.KeyIdentifier.ToPrettyPrint());
		}
		return ToAsciiArmoredString(packetFormat, armorBuilder);
	}

	/// <summary>
	/// Return an ASCII armored String representation of the signature.
	/// The ASCII armor can be configured using the passed <see cref="ArmoredOutputStream.Builder"/>.
	/// </summary>
	/// <param name="packetFormat">decide, which packet format to use when encoding the signature</param>
	/// <param name="armorBuilder">builder for the ASCII armored output stream</param>
	/// <returns>ASCII armored signature</returns>
	/// <remarks>Throws <c>IOException</c> if the signature cannot be encoded</remarks>
	public virtual string ToAsciiArmoredString(PacketFormat packetFormat, ArmoredOutputStream.Builder armorBuilder) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		ArmoredOutputStream aOut = armorBuilder.Build(bOut);
		aOut.Write(GetEncoded(packetFormat));
		aOut.Close();
		return bOut.ToString();
	}

	/// <summary>Return the binary encoding of the signature.</summary>
	/// <value>binary encoding</value>
	/// <remarks>Throws <c>IOException</c> if the signature cannot be encoded</remarks>
	public virtual byte[] Encoded {
		get {
			return GetEncoded(PacketFormat.Roundtrip);
		}
	}

	/// <summary>Return the binary encoding of the signature.</summary>
	/// <param name="packetFormat">decide, which packet format to use when encoding the signature</param>
	/// <returns>binary encoding</returns>
	/// <remarks>Throws <c>IOException</c> if the signature cannot be encoded</remarks>
	public virtual byte[] GetEncoded(PacketFormat packetFormat) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, packetFormat);
		signature.Encode(pOut);
		pOut.Close();
		return bOut.ToByteArray();
	}

	/// <summary><see cref="SignatureSubpacket"/> and the <see cref="OpenPgpSignature"/> that contains it.</summary>
	public sealed partial class OpenPgpSignatureSubpacket {
		internal readonly SignatureSubpacket subpacket;

		internal readonly OpenPgpSignature signature;

		internal readonly bool hashed;

		internal OpenPgpSignatureSubpacket(SignatureSubpacket subpacket, OpenPgpSignature signature, bool hashed) {
			this.signature = signature;
			this.subpacket = subpacket;
			this.hashed = hashed;
		}

		/// <summary>
		/// Create a <see cref="OpenPgpSignature.OpenPgpSignatureSubpacket"/> contained in the hashed area of an <see cref="OpenPgpSignature"/>.
		/// </summary>
		/// <param name="subpacket">subpacket</param>
		/// <param name="signature">the signature containing the subpacket</param>
		/// <returns>OpenPGPSignatureSubpacket</returns>
		public static OpenPgpSignature.OpenPgpSignatureSubpacket Hashed(SignatureSubpacket subpacket, OpenPgpSignature signature) {
			return new OpenPgpSignature.OpenPgpSignatureSubpacket(subpacket, signature, true);
		}

		/// <summary>
		/// Create a <see cref="OpenPgpSignature.OpenPgpSignatureSubpacket"/> contained in the unhashed area of an <see cref="OpenPgpSignature"/>.
		/// </summary>
		/// <param name="subpacket">subpacket</param>
		/// <param name="signature">the signature containing the subpacket</param>
		/// <returns>OpenPGPSignatureSubpacket</returns>
		public static OpenPgpSignature.OpenPgpSignatureSubpacket Unhashed(SignatureSubpacket subpacket, OpenPgpSignature signature) {
			return new OpenPgpSignature.OpenPgpSignatureSubpacket(subpacket, signature, false);
		}

		/// <summary>
		/// Return the <see cref="OpenPgpSignature"/> that contains the <see cref="SignatureSubpacket"/>.
		/// </summary>
		/// <value>signature</value>
		public OpenPgpSignature Signature {
			get {
				return signature;
			}
		}

		/// <summary>Return the <see cref="SignatureSubpacket"/> itself.</summary>
		public SignatureSubpacket Subpacket {
			get {
				return subpacket;
			}
		}

		/// <summary>Return</summary>
		/// <value>true if the subpacket is hashed, false if it is unhashed</value>
		/// <remarks>
		/// <code>true</code> if the subpacket is contained in the hashed area of the <see cref="OpenPgpSignature"/>,
		/// false otherwise.
		/// </remarks>
		public bool IsHashed {
			get {
				return hashed;
			}
		}
	}

	/// <summary>
	/// An <see cref="OpenPgpSignature"/> made over a binary or textual document (e.g. a message).
	/// Also known as a Data Signature.
	/// An <see cref="OpenPgpSignature.OpenPgpDocumentSignature"/> CANNOT live on a <see cref="OpenPgpCertificate"/>.
	/// </summary>
	public partial class OpenPgpDocumentSignature : OpenPgpSignature {
		protected readonly OpenPgpSignature.OpenPgpDocumentSignature attestedSignature;

		/// <summary>Create a document signature of level 0 (signature is made directly over the document).</summary>
		/// <param name="signature">signature</param>
		/// <param name="issuer">public issuer-signing-key-component (or null if not available)</param>
		public OpenPgpDocumentSignature(PgpSignature signature, OpenPgpCertificate.OpenPgpComponentKey issuer) : base(signature, issuer) {
			this.attestedSignature = null;
		}

		/// <summary>
		/// Create a document signature of level greater than 0 (signature is made as an attestation over
		/// other signature(s) + document).
		/// If the attested signature is itself an attestation, it will recursively contain its attested signature.
		/// </summary>
		/// <param name="signature">attestation signature</param>
		/// <param name="issuer">public issuer signing-key-component (or null if not available)</param>
		/// <param name="attestedSignature">the attested signature</param>
		public OpenPgpDocumentSignature(PgpSignature signature, OpenPgpCertificate.OpenPgpComponentKey issuer, OpenPgpSignature.OpenPgpDocumentSignature attestedSignature) : base(signature, issuer) {
			this.attestedSignature = attestedSignature;
		}

		protected override string TargetDisplay {
			get {
				return "<document>";
			}
		}

		/// <summary>
		/// Return the signature attestation level of this signature.
		/// If this signature was created directly over a document, this method returns 0.
		/// A level greater than 0 indicates that the signature is an attestation over at least one other signature.
		/// </summary>
		/// <value>signature attestation level</value>
		public virtual int SignatureLevel {
			get {
				if (attestedSignature == null) {
					return 0;
					// signature over data
				}
				else {
					return 1 + attestedSignature.SignatureLevel;
				}
			}
		}

		/// <summary>Return the attested signature (or null if this is not an attestation signature).</summary>
		/// <value>attested signature or null</value>
		public virtual OpenPgpSignature.OpenPgpDocumentSignature AttestedSignature {
			get {
				return attestedSignature;
			}
		}

		/// <summary>
		/// Verify the correctness of an inline signature by evaluating the corresponding <see cref="PgpOnePassSignature"/>.
		/// </summary>
		/// <param name="ops">one-pass-signature packet</param>
		/// <returns>true if the signature is correct, false otherwise</returns>
		/// <exception cref="PgpException">if the signature cannot be verified</exception>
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

		/// <summary>Verify the correctness of a prefixed-signature.</summary>
		/// <returns>true if the signature is correct, false otherwise</returns>
		/// <exception cref="PgpException">if the signature cannot be verified</exception>
		public virtual bool Verify() {
			isTested = true;
			isCorrect = signature.Verify();
			return isCorrect;
		}

		/// <summary>
		/// Return true, if the signature is valid at this moment.
		/// A valid signature is a binary or text document signature which is effective, correct and was issued by a valid signing key.
		/// </summary>
		/// <returns>true if the signature is valid now.</returns>
		public virtual bool IsValid() {
			return IsValid(OpenPgpImplementation.Instance.Policy());
		}

		/// <summary>
		/// Return true, if the signature is valid at this moment using the given policy.
		/// A valid signature is a binary or text document signature which is effective, correct and was issued by a valid signing key.
		/// </summary>
		/// <param name="policy">policy</param>
		/// <returns>true if the signature is valid now.</returns>
		public virtual bool IsValid(IOpenPgpPolicy policy) {
			return IsValidAt(CreationTime, policy);
		}

		/// <summary>
		/// Return true, if th signature is valid at the given date.
		/// A valid signature is a binary or text document signature which is effective, correct and was issued by a valid signing key.
		/// </summary>
		/// <param name="date">evaluation time</param>
		/// <returns>true if the signature is valid at the given date</returns>
		/// <remarks>
		/// Throws <c>IllegalStateException</c> if the signature has not yet been tested using a <code>verify()</code> method.
		/// </remarks>
		public virtual bool IsValidAt(Date date) {
			return IsValidAt(date, OpenPgpImplementation.Instance.Policy());
		}

		/// <summary>
		/// Return true, if th signature is valid at the given date using the given policy.
		/// A valid signature is a binary or text document signature which is effective, correct and was issued by a valid signing key.
		/// </summary>
		/// <param name="date">evaluation time</param>
		/// <param name="policy">policy</param>
		/// <returns>true if the signature is valid at the given date</returns>
		/// <remarks>
		/// Throws <c>IllegalStateException</c> if the signature has not yet been tested using a <code>verify()</code> method.
		/// </remarks>
		public virtual bool IsValidAt(Date date, IOpenPgpPolicy policy) {
			if (!isTested) {
				throw new System.InvalidOperationException("Signature has not yet been verified.");
			}
			if (!this.IsTestedCorrect) {
				return false;
			}
			// only a binary or text signature is made over a document (RFC9580, section 5.2.1)
			int type = signature.SignatureType;
			if (type != PgpSignature.BinaryDocument && type != PgpSignature.CanonicalTextDocument) {
				return false;
			}
			Sanitize(issuer, policy);
			// effectiveness covers the signature's own Signature Expiration Time (RFC9580, section 5.2.3.18)
			return IsEffectiveAt(date) && issuer.Certificate.PrimaryKey.IsBoundAt(date) && issuer.IsBoundAt(date) && issuer.IsSigningKey(date);
		}

		/// <summary>Check, if the creation time of the signature is within the interval</summary>
		/// <param name="notBefore">earliest accepted creation time</param>
		/// <param name="notAfter">latest accepted creation time</param>
		/// <returns>true if sig was created in bounds, false otherwise</returns>
		/// <remarks><code>notBefore &lt;= creationTime &lt;= notAfter</code></remarks>
		public virtual bool CreatedInBounds(Date notBefore, Date notAfter) {
			return !CreationTime.Before(notBefore) && !CreationTime.After(notAfter);
		}
	}
}
