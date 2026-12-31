namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using AggregateRuntimeException = Org.BouncyCastle.Utilities.AggregateRuntimeException;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Properties = Org.BouncyCastle.Utilities.Properties;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>The TBSCertificate object.</summary>
/// <remarks>
/// <code>
/// TBSCertificate ::= SEQUENCE {
///      version          [ 0 ]  Version DEFAULT v1(0),
///      serialNumber            CertificateSerialNumber,
///      signature               AlgorithmIdentifier,
///      issuer                  Name,
///      validity                Validity,
///      subject                 Name,
///      subjectPublicKeyInfo    SubjectPublicKeyInfo,
///      issuerUniqueID    [ 1 ] IMPLICIT UniqueIdentifier OPTIONAL,
///      subjectUniqueID   [ 2 ] IMPLICIT UniqueIdentifier OPTIONAL,
///      extensions        [ 3 ] Extensions OPTIONAL
///      }
/// </code>
/// <para>
/// Note: issuerUniqueID and subjectUniqueID are both deprecated by the IETF. This class
/// will parse them, but you really shouldn't be creating new ones.</para>
/// </remarks>
public partial class TbsCertificateStructure : Asn1Encodable {
	internal Asn1Sequence seq;

	internal DerInteger version;

	internal DerInteger serialNumber;

	internal AlgorithmIdentifier signature;

	internal X500Name issuer;

	internal global::Org.BouncyCastle.Asn1.X509.Validity validity;

	internal X500Name subject;

	internal global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo subjectPublicKeyInfo;

	internal DerBitString issuerUniqueId;

	internal DerBitString subjectUniqueId;

	internal global::Org.BouncyCastle.Asn1.X509.Extensions extensions;

	public static TbsCertificateStructure GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static TbsCertificateStructure GetInstance(object obj) {
		if (obj is TbsCertificateStructure) {
			return (TbsCertificateStructure)obj;
		}
		else if (obj != null) {
			return new TbsCertificateStructure(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private TbsCertificateStructure() {
		// used by reviewStructure() to drive parse() in collect-all mode;
		// the resulting (possibly invalid) instance is never published.
	}

	private TbsCertificateStructure(Asn1Sequence seq) {
		Parse(seq, null);
	}

	public TbsCertificateStructure(DerInteger version, DerInteger serialNumber, AlgorithmIdentifier signature, global::Org.BouncyCastle.Asn1.X509.X509Name issuer, global::Org.BouncyCastle.Asn1.X509.Validity validity, global::Org.BouncyCastle.Asn1.X509.X509Name subject, global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo subjectPublicKeyInfo, DerBitString issuerUniqueId, DerBitString subjectUniqueId, global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		X500Name issuer_ = X500Name.GetInstance(issuer);
		X500Name subject_ = X500Name.GetInstance(subject);
		global::Org.BouncyCastle.Asn1.X509.Extensions extensions_ = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(extensions);
		if (serialNumber == null) {
			throw new System.ArgumentNullException(null, "'serialNumber' cannot be null");
		}
		if (signature == null) {
			throw new System.ArgumentNullException(null, "'signature' cannot be null");
		}
		if (issuer_ == null) {
			throw new System.ArgumentNullException(null, "'issuer' cannot be null");
		}
		if (issuer_.Size() == 0) {
			throw new System.ArgumentException("certificate issuer is an empty distinguished name");
		}
		if (validity == null) {
			throw new System.ArgumentNullException(null, "'validity' cannot be null");
		}
		if (subject_ == null) {
			throw new System.ArgumentNullException(null, "'subject' cannot be null");
		}
		if (subjectPublicKeyInfo == null) {
			throw new System.ArgumentNullException(null, "'subjectPublicKeyInfo' cannot be null");
		}
		this.version = version != null ? version : DerInteger.Zero;
		this.serialNumber = serialNumber;
		this.signature = signature;
		this.issuer = issuer_;
		this.validity = validity;
		this.subject = subject_;
		this.subjectPublicKeyInfo = subjectPublicKeyInfo;
		this.issuerUniqueId = issuerUniqueId;
		this.subjectUniqueId = subjectUniqueId;
		this.extensions = extensions_;
		this.seq = null;
	}

	/// <summary>
	/// Re-run the parse of a candidate tbsCertificate SEQUENCE collecting every problem the
	/// strict <c>getInstance(...)</c> path would have thrown, instead of stopping at the
	/// first. The strict path and this share one parse method (see <c>parse</c>); the only
	/// difference is the error sink. Intended for diagnostic/reporting tooling
	/// (e.g. <c>org.bouncycastle.cert.X509CertificateReviewer</c>, github #1508); it does
	/// not relax any rule and does not publish a partially-parsed certificate.
	/// </summary>
	/// <param name="seq">the candidate tbsCertificate SEQUENCE.</param>
	/// <returns>
	/// the exceptions the strict path would have thrown, one per problem, in parse
	///         order (empty if none).
	/// </returns>
	public static List<object> ReviewStructure(Asn1Sequence seq) {
		List<object> errors = new ArrayList<object>();
		try {
			(new TbsCertificateStructure()).Parse(seq, errors);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			// a structural sub-field failure (e.g. a field of the wrong ASN.1 type) aborts
			// enumeration; surface the exception so the caller still learns something went wrong.
			errors.Add(e);
		}
		return errors;
	}

	private void Parse(Asn1Sequence seq, List<object> errors) {
		int seqStart = 0;
		this.seq = seq;
		//
		// some certficates don't include a version number - we assume v1
		//
		if (seq.GetObjectAt(0) is Asn1TaggedObject) {
			version = DerInteger.GetInstance((Asn1TaggedObject)seq.GetObjectAt(0), true);
		}
		else {
			seqStart = -1;
			// field 0 is missing!
			version = DerInteger.Zero;
		}
		bool isV1 = false;
		bool isV2 = false;
		if (version.HasValue(0)) {
			isV1 = true;
		}
		else if (version.HasValue(1)) {
			isV2 = true;
		}
		else if (!version.HasValue(2)) {
			ReportProblem(errors, "version number not recognised");
			// collecting only: treat an unrecognised version as v3 so the v1/v2 profile
			// checks below are not spuriously reported on top of the bad-version one.
		}
		serialNumber = DerInteger.GetInstance(seq.GetObjectAt(seqStart + 1));
		signature = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(seqStart + 2));
		issuer = X500Name.GetInstance(seq.GetObjectAt(seqStart + 3));
		// RFC 5280 sec. 4.1.2.4: certificate issuer MUST be a non-empty DN. Some non-PKIX
		// profiles (e.g. the libp2p TLS profile) carry an empty issuer in self-signed identity
		// certificates, so the strict parse can be relaxed with the property below - the
		// reviewer reports the problem regardless, and generation stays strict.
		if (issuer.Size() == 0) {
			if (errors != null || !Properties.IsOverrideSet(Properties.X509AllowEmptyIssuerCert)) {
				ReportProblem(errors, "certificate issuer is an empty distinguished name");
			}
		}
		validity = global::Org.BouncyCastle.Asn1.X509.Validity.GetInstance(seq.GetObjectAt(seqStart + 4));
		subject = X500Name.GetInstance(seq.GetObjectAt(seqStart + 5));
		subjectPublicKeyInfo = global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo.GetInstance(seq.GetObjectAt(seqStart + 6));
		int extras = seq.Count - (seqStart + 6) - 1;
		if (extras != 0 && isV1) {
			ReportProblem(errors, "version 1 certificate contains extra data");
		}
		// issuerUniqueID [1], subjectUniqueID [2] and extensions [3], each at most once and in that order
		int lastTagNo = 0;
		for (int pos = seqStart + 7; pos < seq.Count; pos++) {
			Asn1TaggedObject extra = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos));
			if (extra == null) {
				ReportProblem(errors, "unexpected element at position " + pos);
				continue;
			}
			if (extra.TagNo <= lastTagNo) {
				ReportProblem(errors, "tag [" + extra.TagNo + "] repeated or out of order");
				continue;
			}
			lastTagNo = extra.TagNo;
			switch (extra.TagNo) {
			case 1:
				issuerUniqueId = DerBitString.GetInstance(extra, false);
				break;
			case 2:
				subjectUniqueId = DerBitString.GetInstance(extra, false);
				break;
			case 3:
				{
					if (isV2) {
						ReportProblem(errors, "version 2 certificate cannot contain extensions");
					}
					Asn1Sequence extSeq = Asn1Sequence.GetInstance(extra, true);
					if (errors == null) {
						extensions = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(extSeq);
					}
					else {
						// collecting: enumerate every repeated/malformed extension rather than
						// aborting on the first, using Extensions' own shared checks.
						List<object> extProblems = global::Org.BouncyCastle.Asn1.X509.Extensions.ReviewStructure(extSeq);
						if (!extProblems.IsEmpty()) {
							errors.Add(new AggregateRuntimeException("invalid extension(s)", extProblems));
						}
					}
					break;
				}
			default:
				ReportProblem(errors, "unknown tag encountered: " + extra.TagNo);
				break;
			}
		}
	}

	/// <summary>
	/// Report a parse problem: in strict mode (<c>errors == null</c>) throw immediately as
	/// the legacy parse always has; in collect mode record the exception and continue. Because
	/// the strict sink throws here, no statement after a call site executes in strict mode, so
	/// strict parsing behaviour and messages are unchanged.
	/// </summary>
	private static void ReportProblem(List<object> errors, string message) {
		System.ArgumentException problem = new System.ArgumentException(message);
		if (errors == null) {
			throw problem;
		}
		errors.Add(problem);
	}

	public virtual int Version {
		get {
			return version.IntValueExact + 1;
		}
	}

	public virtual DerInteger VersionNumber {
		get {
			return version;
		}
	}

	public virtual DerInteger SerialNumber {
		get {
			return serialNumber;
		}
	}

	public virtual AlgorithmIdentifier Signature {
		get {
			return signature;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Issuer {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(issuer);
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.Validity Validity {
		get {
			return validity;
		}
	}

	public virtual Time StartDate {
		get {
			return validity.NotBefore;
		}
	}

	public virtual Time EndDate {
		get {
			return validity.NotAfter;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Subject {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(subject);
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo SubjectPublicKeyInfo {
		get {
			return subjectPublicKeyInfo;
		}
	}

	public virtual DerBitString IssuerUniqueID {
		get {
			return issuerUniqueId;
		}
	}

	public virtual DerBitString SubjectUniqueID {
		get {
			return subjectUniqueId;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions Extensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(extensions);
		}
	}

	public override Asn1Object ToAsn1Object() {
		if (seq != null) {
			if (Properties.GetPropertyValue("org.bouncycastle.x509.allow_non-der_tbscert") != null) {
				if (Properties.IsOverrideSet("org.bouncycastle.x509.allow_non-der_tbscert")) {
					return seq;
				}
			}
			else {
				return seq;
			}
		}
		Asn1EncodableVector v = new Asn1EncodableVector(10);
		// DEFAULT Zero
		if (!version.HasValue(0)) {
			v.Add(new DerTaggedObject(true, 0, version));
		}
		v.Add(serialNumber);
		v.Add(signature);
		v.Add(issuer);
		v.Add(validity);
		v.Add(subject);
		v.Add(subjectPublicKeyInfo);
		// Note: implicit tag
		if (issuerUniqueId != null) {
			v.Add(new DerTaggedObject(false, 1, issuerUniqueId));
		}
		// Note: implicit tag
		if (subjectUniqueId != null) {
			v.Add(new DerTaggedObject(false, 2, subjectUniqueId));
		}
		if (extensions != null) {
			v.Add(new DerTaggedObject(true, 3, extensions));
		}
		return new DerSequence(v);
	}
}
