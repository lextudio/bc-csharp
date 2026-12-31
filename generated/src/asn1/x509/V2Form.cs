namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class V2Form : Asn1Encodable {
	internal GeneralNames issuerName;

	internal IssuerSerial baseCertificateID;

	internal global::Org.BouncyCastle.Asn1.X509.ObjectDigestInfo objectDigestInfo;

	public static V2Form GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static V2Form GetInstance(object obj) {
		if (obj is V2Form) {
			return (V2Form)obj;
		}
		else if (obj != null) {
			return new V2Form(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public V2Form(GeneralNames issuerName) : this(issuerName, null, null) {
	}

	public V2Form(GeneralNames issuerName, IssuerSerial baseCertificateID) : this(issuerName, baseCertificateID, null) {
	}

	public V2Form(GeneralNames issuerName, global::Org.BouncyCastle.Asn1.X509.ObjectDigestInfo objectDigestInfo) : this(issuerName, null, objectDigestInfo) {
	}

	public V2Form(GeneralNames issuerName, IssuerSerial baseCertificateID, global::Org.BouncyCastle.Asn1.X509.ObjectDigestInfo objectDigestInfo) {
		this.issuerName = issuerName;
		this.baseCertificateID = baseCertificateID;
		this.objectDigestInfo = objectDigestInfo;
	}

	private V2Form(Asn1Sequence seq) {
		if (seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int index = 0;
		if (seq.Count > 0 && !(seq.GetObjectAt(0) is Asn1TaggedObject)) {
			index++;
			this.issuerName = GeneralNames.GetInstance(seq.GetObjectAt(0));
		}
		int lastTagNo = -1;
		for (int i = index; i != seq.Count; i++) {
			Asn1TaggedObject o = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
			if (o.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + o.TagNo + "] repeated or out of order");
			}
			lastTagNo = o.TagNo;
			if (o.TagNo == 0) {
				baseCertificateID = IssuerSerial.GetInstance(o, false);
			}
			else if (o.TagNo == 1) {
				objectDigestInfo = global::Org.BouncyCastle.Asn1.X509.ObjectDigestInfo.GetInstance(o, false);
			}
			else {
				throw new System.ArgumentException("Bad tag number: " + o.TagNo);
			}
		}
	}

	public virtual GeneralNames IssuerName {
		get {
			return issuerName;
		}
	}

	public virtual IssuerSerial BaseCertificateID {
		get {
			return baseCertificateID;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.ObjectDigestInfo ObjectDigestInfo {
		get {
			return objectDigestInfo;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  V2Form ::= SEQUENCE {
	///       issuerName            GeneralNames  OPTIONAL,
	///       baseCertificateID     [0] IssuerSerial  OPTIONAL,
	///       objectDigestInfo      [1] ObjectDigestInfo  OPTIONAL
	///         -- issuerName MUST be present in this profile
	///         -- baseCertificateID and objectDigestInfo MUST NOT
	///         -- be present in this profile
	///  }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		if (issuerName != null) {
			v.Add(issuerName);
		}
		if (baseCertificateID != null) {
			v.Add(new DerTaggedObject(false, 0, baseCertificateID));
		}
		if (objectDigestInfo != null) {
			v.Add(new DerTaggedObject(false, 1, objectDigestInfo));
		}
		return new DerSequence(v);
	}
}
