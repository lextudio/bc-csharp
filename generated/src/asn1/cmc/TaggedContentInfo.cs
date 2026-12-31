namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using ContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// TaggedContentInfo ::= SEQUENCE {
///       bodyPartID              BodyPartID,
///       contentInfo             ContentInfo
/// }
/// </code>
/// </summary>
public partial class TaggedContentInfo : Asn1Encodable {
	private readonly BodyPartID bodyPartID;

	private readonly ContentInfo contentInfo;

	public TaggedContentInfo(BodyPartID bodyPartID, ContentInfo contentInfo) {
		this.bodyPartID = bodyPartID;
		this.contentInfo = contentInfo;
	}

	private TaggedContentInfo(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.bodyPartID = BodyPartID.GetInstance(seq.GetObjectAt(0));
		this.contentInfo = ContentInfo.GetInstance(seq.GetObjectAt(1));
	}

	public static TaggedContentInfo GetInstance(object o) {
		if (o is TaggedContentInfo) {
			return (TaggedContentInfo)o;
		}
		if (o != null) {
			return new TaggedContentInfo(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public static TaggedContentInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(bodyPartID, contentInfo);
	}

	public virtual BodyPartID BodyPartID {
		get {
			return bodyPartID;
		}
	}

	public virtual ContentInfo ContentInfo {
		get {
			return contentInfo;
		}
	}
}
