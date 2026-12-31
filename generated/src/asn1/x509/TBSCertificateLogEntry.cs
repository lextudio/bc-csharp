namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>Represents the ASN.1 structure TBSCertificateLogEntry.</summary>
/// <remarks>
/// <para>
/// TBSCertificateLogEntry ::= SEQUENCE {
/// version               [0] EXPLICIT Version DEFAULT v1,
/// issuer                    Name,
/// validity                  Validity,
/// subject                   Name,
/// subjectPublicKeyAlgorithm AlgorithmIdentifier,
/// subjectPublicKeyInfoHash  OCTET STRING,
/// issuerUniqueID        [1] IMPLICIT UniqueIdentifier OPTIONAL,
/// subjectUniqueID       [2] IMPLICIT UniqueIdentifier OPTIONAL,
/// extensions            [3] EXPLICIT Extensions OPTIONAL
/// }
/// </para><para>
/// This structure is similar to the TBSCertificate defined in
/// <see cref="TbsCertificateStructure"/>, but replaces the
/// SubjectPublicKeyInfo with a hash of the SubjectPublicKeyInfo.</para>
/// </remarks>
public partial class TbsCertificateLogEntry : Asn1Encodable {
	private DerInteger version;

	private X500Name issuer;

	private Validity validity;

	private X500Name subject;

	private AlgorithmIdentifier subjectPublicKeyAlgorithm;

	private Asn1OctetString subjectPublicKeyInfoHash;

	private DerBitString issuerUniqueID;

	private DerBitString subjectUniqueID;

	private Extensions extensions;

	public static TbsCertificateLogEntry GetInstance(object obj) {
		if (obj is TbsCertificateLogEntry) {
			return (TbsCertificateLogEntry)obj;
		}
		else if (obj != null) {
			return new TbsCertificateLogEntry(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private TbsCertificateLogEntry(Asn1Sequence seq) {
		int index = 0;
		Asn1Encodable current = seq.GetObjectAt(index);
		if (current is Asn1TaggedObject) {
			Asn1TaggedObject tagged = Asn1TaggedObject.GetInstance(current);
			if (tagged.TagNo == 0) {
				version = DerInteger.GetInstance(tagged, true);
				index++;
			}
		}
		if (version == null) {
			version = new DerInteger(0);
			// v1 default
		}
		issuer = X500Name.GetInstance(seq.GetObjectAt(index++));
		validity = Validity.GetInstance(seq.GetObjectAt(index++));
		subject = X500Name.GetInstance(seq.GetObjectAt(index++));
		subjectPublicKeyAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(index++));
		subjectPublicKeyInfoHash = Asn1OctetString.GetInstance(seq.GetObjectAt(index++));
		int lastTagNo = 0;
		while (index < seq.Count) {
			Asn1TaggedObject tagged = Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.ContextSpecific);
			if (tagged.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tagged.TagNo + "] repeated or out of order");
			}
			lastTagNo = tagged.TagNo;
			switch (tagged.TagNo) {
			case 1:
				issuerUniqueID = DerBitString.GetInstance(tagged, false);
				break;
			case 2:
				subjectUniqueID = DerBitString.GetInstance(tagged, false);
				break;
			case 3:
				extensions = Extensions.GetInstance(tagged, true);
				break;
			default:
				throw new System.ArgumentException("unknown tag: " + tagged.TagNo);
			}
		}
	}

	/// <summary>
	/// Convenience constructor that mirrors the per-entry fields of an existing
	/// <see cref="TbsCertificateStructure"/>, substituting the SubjectPublicKeyInfo with the
	/// supplied hash. Version, issuer, validity, subject, the public-key
	/// algorithm, unique IDs and extensions are copied from <c>tbsCert</c>;
	/// the serial number and outer signature algorithm carried by the
	/// TBSCertificate are intentionally not represented here.
	/// </summary>
	/// <param name="tbsCert">TBSCertificate to copy the shared fields from.</param>
	/// <param name="subjectPublicKeyInfoHash">hash of the encoded SubjectPublicKeyInfo.</param>
	public TbsCertificateLogEntry(TbsCertificateStructure tbsCert, byte[] subjectPublicKeyInfoHash) : this(tbsCert.VersionNumber, X500Name.GetInstance(tbsCert.Issuer), tbsCert.Validity, X500Name.GetInstance(tbsCert.Subject), tbsCert.SubjectPublicKeyInfo.Algorithm, new DerOctetString(subjectPublicKeyInfoHash), tbsCert.IssuerUniqueID, tbsCert.SubjectUniqueID, Extensions.GetInstance(tbsCert.Extensions)) {
	}

	public TbsCertificateLogEntry(DerInteger version, X500Name issuer, Validity validity, X500Name subject, AlgorithmIdentifier subjectPublicKeyAlgorithm, Asn1OctetString subjectPublicKeyInfoHash, DerBitString issuerUniqueID, DerBitString subjectUniqueID, Extensions extensions) {
		this.version = version;
		this.issuer = issuer;
		this.validity = validity;
		this.subject = subject;
		this.subjectPublicKeyAlgorithm = subjectPublicKeyAlgorithm;
		this.subjectPublicKeyInfoHash = subjectPublicKeyInfoHash;
		this.issuerUniqueID = issuerUniqueID;
		this.subjectUniqueID = subjectUniqueID;
		this.extensions = extensions;
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual X500Name Issuer {
		get {
			return issuer;
		}
	}

	public virtual Validity Validity {
		get {
			return validity;
		}
	}

	public virtual X500Name Subject {
		get {
			return subject;
		}
	}

	public virtual AlgorithmIdentifier SubjectPublicKeyAlgorithm {
		get {
			return subjectPublicKeyAlgorithm;
		}
	}

	public virtual Asn1OctetString SubjectPublicKeyInfoHash {
		get {
			return subjectPublicKeyInfoHash;
		}
	}

	public virtual DerBitString IssuerUniqueID {
		get {
			return issuerUniqueID;
		}
	}

	public virtual DerBitString SubjectUniqueID {
		get {
			return subjectUniqueID;
		}
	}

	public virtual Extensions GetExtensions() {
		return extensions;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(9);
		if (!version.HasValue(0)) {
			v.Add(new DerTaggedObject(true, 0, version));
		}
		v.Add(issuer);
		v.Add(validity);
		v.Add(subject);
		v.Add(subjectPublicKeyAlgorithm);
		v.Add(subjectPublicKeyInfoHash);
		if (issuerUniqueID != null) {
			v.Add(new DerTaggedObject(false, 1, issuerUniqueID));
		}
		if (subjectUniqueID != null) {
			v.Add(new DerTaggedObject(false, 2, subjectUniqueID));
		}
		if (extensions != null) {
			v.Add(new DerTaggedObject(true, 3, extensions));
		}
		return new DerSequence(v);
	}
}
