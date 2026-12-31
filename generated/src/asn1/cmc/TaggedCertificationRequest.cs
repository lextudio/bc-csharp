namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///       TaggedCertificationRequest ::= SEQUENCE {
///                  bodyPartID            BodyPartID,
///                  certificationRequest  CertificationRequest
///       }
/// </code>
/// </summary>
public partial class TaggedCertificationRequest : Asn1Encodable {
	private readonly BodyPartID bodyPartID;

	private readonly CertificationRequest certificationRequest;

	public TaggedCertificationRequest(BodyPartID bodyPartID, CertificationRequest certificationRequest) {
		this.bodyPartID = bodyPartID;
		this.certificationRequest = certificationRequest;
	}

	private TaggedCertificationRequest(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.bodyPartID = BodyPartID.GetInstance(seq.GetObjectAt(0));
		this.certificationRequest = CertificationRequest.GetInstance(seq.GetObjectAt(1));
	}

	public static TaggedCertificationRequest GetInstance(object o) {
		if (o is TaggedCertificationRequest) {
			return (TaggedCertificationRequest)o;
		}
		if (o != null) {
			return new TaggedCertificationRequest(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public static TaggedCertificationRequest GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public virtual BodyPartID BodyPartID {
		get {
			return bodyPartID;
		}
	}

	public virtual CertificationRequest CertificationRequest {
		get {
			return certificationRequest;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(bodyPartID, certificationRequest);
	}
}
