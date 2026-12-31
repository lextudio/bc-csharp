namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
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
/// will parse them, but you really shouldn't be creating new ones.</para><para>Deprecated. use TBSCertificate</para>
/// </remarks>
public partial class TbsCertificateStructure_ : Asn1Encodable, IX509ObjectIdentifiers, IPkcsObjectIdentifiers {
	internal Asn1Sequence seq;

	internal DerInteger version;

	internal DerInteger serialNumber;

	internal AlgorithmIdentifier signature;

	internal X500Name issuer;

	internal Validity validity;

	internal X500Name subject;

	internal SubjectPublicKeyInfo subjectPublicKeyInfo;

	internal DerBitString issuerUniqueId;

	internal DerBitString subjectUniqueId;

	internal X509Extensions extensions;

	public static TbsCertificateStructure_ GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static TbsCertificateStructure_ GetInstance(object obj) {
		if (obj is TbsCertificateStructure_) {
			return (TbsCertificateStructure_)obj;
		}
		else if (obj != null) {
			return new TbsCertificateStructure_(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public TbsCertificateStructure_(Asn1Sequence seq) {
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
		serialNumber = DerInteger.GetInstance(seq.GetObjectAt(seqStart + 1));
		signature = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(seqStart + 2));
		issuer = X500Name.GetInstance(seq.GetObjectAt(seqStart + 3));
		validity = Validity.GetInstance(seq.GetObjectAt(seqStart + 4));
		subject = X500Name.GetInstance(seq.GetObjectAt(seqStart + 5));
		subjectPublicKeyInfo = SubjectPublicKeyInfo.GetInstance(seq.GetObjectAt(seqStart + 6));
		// issuerUniqueID [1], subjectUniqueID [2] and extensions [3], each at most once and in that order
		int lastTagNo = 0;
		for (int pos = seqStart + 7; pos < seq.Count; pos++) {
			Asn1TaggedObject extra = Asn1TaggedObject.GetInstance(seq.GetObjectAt(pos), IBerTags.ContextSpecific);
			if (extra.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + extra.TagNo + "] repeated or out of order");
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
				extensions = X509Extensions.GetInstance(extra);
				break;
			default:
				throw new System.ArgumentException("unknown tag encountered: " + extra.TagNo);
			}
		}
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

	public virtual X500Name Subject {
		get {
			return subject;
		}
	}

	public virtual SubjectPublicKeyInfo SubjectPublicKeyInfo {
		get {
			return subjectPublicKeyInfo;
		}
	}

	public virtual DerBitString IssuerUniqueId {
		get {
			return issuerUniqueId;
		}
	}

	public virtual DerBitString SubjectUniqueId {
		get {
			return subjectUniqueId;
		}
	}

	public virtual X509Extensions GetExtensions() {
		return extensions;
	}

	public override Asn1Object ToAsn1Object() {
		return seq;
	}
}
