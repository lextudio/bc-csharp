namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;
using X509Name = Org.BouncyCastle.Asn1.X509.X509Name;

/// <summary>PKCS10 CertificationRequestInfo object.</summary>
/// <remarks>
/// <code>
///  CertificationRequestInfo ::= SEQUENCE {
///   version             INTEGER { v1(0) } (v1,...),
///   subject             Name,
///   subjectPKInfo   SubjectPublicKeyInfo{{ PKInfoAlgorithms }},
///   attributes          [0] Attributes{{ CRIAttributes }}
///  }
///
///  Attributes { ATTRIBUTE:IOSet } ::= SET OF Attribute{{ IOSet }}
///
///  Attribute { ATTRIBUTE:IOSet } ::= SEQUENCE {
///    type    ATTRIBUTE.&amp;id({IOSet}),
///    values  SET SIZE(1..MAX) OF ATTRIBUTE.&amp;Type({IOSet}{\@type})
///  }
/// </code>
/// </remarks>
public partial class CertificationRequestInfo : Asn1Encodable {
	internal DerInteger version = DerInteger.Zero;

	internal X500Name subject;

	internal global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo subjectPKInfo;

	internal Asn1Set attributes = null;

	public static CertificationRequestInfo GetInstance(object obj) {
		if (obj is CertificationRequestInfo) {
			return (CertificationRequestInfo)obj;
		}
		else if (obj != null) {
			return new CertificationRequestInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Basic constructor.</summary>
	/// <param name="subject">subject to be associated with the public key</param>
	/// <param name="pkInfo">public key to be associated with subject</param>
	/// <param name="attributes">any attributes to be associated with the request.</param>
	/// <remarks>
	/// Note: Early on a lot of CAs would only accept messages with attributes missing. As the ASN.1 def shows
	/// the attributes field is not optional so should always at least contain an empty set. If a fully compliant
	/// request is required, pass in an empty set, the class will otherwise interpret a null as it should
	/// encode the request with the field missing.
	/// </remarks>
	public CertificationRequestInfo(X500Name subject, global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo pkInfo, Asn1Set attributes) {
		if ((subject == null) || (pkInfo == null)) {
			throw new System.ArgumentException("Not all mandatory fields set in CertificationRequestInfo generator.");
		}
		ValidateAttributes(attributes);
		this.subject = subject;
		this.subjectPKInfo = pkInfo;
		this.attributes = attributes;
	}

	/// <remarks>Deprecated. use X500Name method.</remarks>
	public CertificationRequestInfo(X509Name subject, global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo pkInfo, Asn1Set attributes) : this(X500Name.GetInstance(subject.ToAsn1Object()), pkInfo, attributes) {
	}

	private CertificationRequestInfo(Asn1Sequence seq) {
		if (seq.Count < 3 || seq.Count > 4) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		version = DerInteger.GetInstance(seq.GetObjectAt(0));
		subject = X500Name.GetInstance(seq.GetObjectAt(1));
		subjectPKInfo = global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo.GetInstance(seq.GetObjectAt(2));
		//
		// some CertificationRequestInfo objects seem to treat this field
		// as optional.
		//
		if (seq.Count > 3) {
			Asn1TaggedObject tagobj = Asn1TaggedObject.GetInstance(seq.GetObjectAt(3), IBerTags.ContextSpecific, 0);
			attributes = Asn1Set.GetInstance(tagobj, false);
		}
		ValidateAttributes(attributes);
		if ((subject == null) || (version == null) || (subjectPKInfo == null)) {
			throw new System.ArgumentException("Not all mandatory fields set in CertificationRequestInfo generator.");
		}
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Subject {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(subject);
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo SubjectPublicKeyInfo {
		get {
			return subjectPKInfo;
		}
	}

	public virtual Asn1Set Attributes {
		get {
			return attributes;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(version);
		v.Add(subject);
		v.Add(subjectPKInfo);
		if (attributes != null) {
			v.Add(new DerTaggedObject(false, 0, attributes));
		}
		return new DerSequence(v);
	}

	private static void ValidateAttributes(Asn1Set attributes) {
		if (attributes == null) {
			return;
		}
		for (Enumeration<object> en = attributes.GetObjects(); en.HasMoreElements(); ) {
			Attribute attr = Attribute.GetInstance(en.NextElement());
			if (attr.GetAttrType().Equals(IPkcsObjectIdentifiers.Pkcs9AtChallengePassword)) {
				if (attr.GetAttrValues().Count != 1) {
					throw new System.ArgumentException("challengePassword attribute must have one value");
				}
			}
		}
	}
}
