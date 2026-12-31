namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using CertReqMsg = Org.BouncyCastle.Asn1.Crmf.CertReqMsg;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <code>
///       TaggedRequest ::= CHOICE {
///             tcr               [0] TaggedCertificationRequest,
///             crm               [1] CertReqMsg,
///             orm               [2] SEQUENCE {
///             bodyPartID            BodyPartID,
///             requestMessageType    OBJECT IDENTIFIER,
///             requestMessageValue   ANY DEFINED BY requestMessageType
///      }
///  }
/// </code>
/// </summary>
public partial class TaggedRequest : Asn1Encodable, IAsn1Choice {
	public const int Tcr = 0;

	public const int Crm = 1;

	public const int Orm = 2;

	private readonly int tagNo;

	private readonly Asn1Encodable value;

	public TaggedRequest(TaggedCertificationRequest tcr) {
		this.tagNo = Tcr;
		this.value = tcr;
	}

	public TaggedRequest(CertReqMsg crm) {
		this.tagNo = Crm;
		this.value = crm;
	}

	private TaggedRequest(Asn1Sequence orm) {
		this.tagNo = Orm;
		this.value = orm;
	}

	public static TaggedRequest GetInstance(object obj) {
		if (obj is TaggedRequest) {
			return (TaggedRequest)obj;
		}
		if (obj != null) {
			if (obj is Asn1Encodable) {
				Asn1TaggedObject asn1Prim = Asn1TaggedObject.GetInstance(((Asn1Encodable)obj).ToAsn1Object());
				switch (asn1Prim.TagNo) {
				case 0:
					return new TaggedRequest(TaggedCertificationRequest.GetInstance(asn1Prim, false));
				case 1:
					return new TaggedRequest(CertReqMsg.GetInstance(asn1Prim, false));
				case 2:
					return new TaggedRequest(Asn1Sequence.GetInstance(asn1Prim, false));
				default:
					throw new System.ArgumentException("unknown tag in getInstance(): " + asn1Prim.TagNo);
				}
			}
			if (obj is byte[]) {
				try {
					return GetInstance(Asn1Object.FromByteArray((byte[])obj));
				}
				catch (System.IO.IOException e) {
					throw new System.ArgumentException("unknown encoding in getInstance()");
				}
			}
			throw new System.ArgumentException("unknown object in getInstance(): " + obj.GetType().GetName());
		}
		return null;
	}

	public virtual int TagNo {
		get {
			return tagNo;
		}
	}

	public virtual Asn1Encodable Value {
		get {
			return value;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerTaggedObject(false, tagNo, value);
	}
}
