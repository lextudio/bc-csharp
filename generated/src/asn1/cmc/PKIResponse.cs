namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///    --  This defines the response message in the protocol
///  id-cct-PKIResponse OBJECT IDENTIFIER ::= { id-cct 3 }
///
/// ResponseBody ::= PKIResponse
///
/// PKIResponse ::= SEQUENCE {
///     controlSequence   SEQUENCE SIZE(0..MAX) OF TaggedAttribute,
///     cmsSequence       SEQUENCE SIZE(0..MAX) OF TaggedContentInfo,
///     otherMsgSequence  SEQUENCE SIZE(0..MAX) OF OtherMsg
/// }
/// </code>
/// </summary>
public partial class PkiResponse : Asn1Encodable {
	public static readonly TaggedContentInfo[] EmptyCmsSequence = new TaggedContentInfo[0];

	public static readonly OtherMsg[] EmptyOtherMsg = new OtherMsg[0];

	private readonly Asn1Sequence controlSequence;

	private readonly Asn1Sequence cmsSequence;

	private readonly Asn1Sequence otherMsgSequence;

	private PkiResponse(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.controlSequence = Asn1Sequence.GetInstance(seq.GetObjectAt(0));
		this.cmsSequence = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		this.otherMsgSequence = Asn1Sequence.GetInstance(seq.GetObjectAt(2));
	}

	public PkiResponse(TaggedAttribute controlSequence) {
		this.controlSequence = new DerSequence(controlSequence);
		this.cmsSequence = new DerSequence();
		this.otherMsgSequence = new DerSequence();
	}

	public PkiResponse(TaggedAttribute[] controlSequence, TaggedContentInfo[] cmsSequence, OtherMsg[] otherMsgSequence) {
		this.controlSequence = new DerSequence(controlSequence);
		this.cmsSequence = new DerSequence(cmsSequence);
		this.otherMsgSequence = new DerSequence(otherMsgSequence);
	}

	public static PkiResponse GetInstance(object o) {
		if (o is PkiResponse) {
			return (PkiResponse)o;
		}
		if (o != null) {
			return new PkiResponse(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public static PkiResponse GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(controlSequence);
		v.Add(cmsSequence);
		v.Add(otherMsgSequence);
		return new DerSequence(v);
	}

	public virtual Asn1Sequence ControlSequence {
		get {
			return controlSequence;
		}
	}

	public virtual Asn1Sequence CmsSequence {
		get {
			return cmsSequence;
		}
	}

	public virtual Asn1Sequence OtherMsgSequence {
		get {
			return otherMsgSequence;
		}
	}
}
