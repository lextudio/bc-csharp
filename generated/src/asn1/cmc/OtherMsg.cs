namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// OtherMsg ::= SEQUENCE {
///     bodyPartID        BodyPartID,
///     otherMsgType      OBJECT IDENTIFIER,
///     otherMsgValue     ANY DEFINED BY otherMsgType }
/// </code>
/// </summary>
public partial class OtherMsg : Asn1Encodable {
	private readonly BodyPartID bodyPartID;

	private readonly DerObjectIdentifier otherMsgType;

	private readonly Asn1Encodable otherMsgValue;

	public OtherMsg(BodyPartID bodyPartID, DerObjectIdentifier otherMsgType, Asn1Encodable otherMsgValue) {
		this.bodyPartID = bodyPartID;
		this.otherMsgType = otherMsgType;
		this.otherMsgValue = otherMsgValue;
	}

	private OtherMsg(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.bodyPartID = BodyPartID.GetInstance(seq.GetObjectAt(0));
		this.otherMsgType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(1));
		this.otherMsgValue = seq.GetObjectAt(2);
	}

	public static OtherMsg GetInstance(object o) {
		if (o is OtherMsg) {
			return (OtherMsg)o;
		}
		if (o != null) {
			return new OtherMsg(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public static OtherMsg GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(bodyPartID);
		v.Add(otherMsgType);
		v.Add(otherMsgValue);
		return new DerSequence(v);
	}

	public virtual BodyPartID BodyPartID {
		get {
			return bodyPartID;
		}
	}

	public virtual DerObjectIdentifier OtherMsgType {
		get {
			return otherMsgType;
		}
	}

	public virtual Asn1Encodable OtherMsgValue {
		get {
			return otherMsgValue;
		}
	}
}
