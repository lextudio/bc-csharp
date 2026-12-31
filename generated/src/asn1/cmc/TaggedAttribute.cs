namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>TaggedAttribute from RFC5272</summary>
/// <remarks>
/// <code>
/// TaggedAttribute ::= SEQUENCE {
/// bodyPartID         BodyPartID,
/// attrType           OBJECT IDENTIFIER,
/// attrValues         SET OF AttributeValue
/// }
/// </code>
/// </remarks>
public partial class TaggedAttribute : Asn1Encodable {
	private readonly BodyPartID bodyPartID;

	private readonly DerObjectIdentifier attrType;

	private readonly Asn1Set attrValues;

	public static TaggedAttribute GetInstance(object o) {
		if (o is TaggedAttribute) {
			return (TaggedAttribute)o;
		}
		if (o != null) {
			return new TaggedAttribute(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private TaggedAttribute(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.bodyPartID = BodyPartID.GetInstance(seq.GetObjectAt(0));
		this.attrType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(1));
		this.attrValues = Asn1Set.GetInstance(seq.GetObjectAt(2));
	}

	public TaggedAttribute(BodyPartID bodyPartID, DerObjectIdentifier attrType, Asn1Set attrValues) {
		this.bodyPartID = bodyPartID;
		this.attrType = attrType;
		this.attrValues = attrValues;
	}

	public virtual BodyPartID BodyPartID {
		get {
			return bodyPartID;
		}
	}

	public virtual DerObjectIdentifier AttrType {
		get {
			return attrType;
		}
	}

	public virtual Asn1Set AttrValues {
		get {
			return attrValues;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(new Asn1Encodable[] { bodyPartID, attrType, attrValues });
	}
}
