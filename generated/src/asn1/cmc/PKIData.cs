namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// PKIData ::= SEQUENCE {
/// controlSequence    SEQUENCE SIZE(0..MAX) OF TaggedAttribute,
/// reqSequence        SEQUENCE SIZE(0..MAX) OF TaggedRequest,
/// cmsSequence        SEQUENCE SIZE(0..MAX) OF TaggedContentInfo,
/// otherMsgSequence   SEQUENCE SIZE(0..MAX) OF OtherMsg
/// }
/// </code>
/// </summary>
public partial class PkiData : Asn1Encodable {
	private readonly TaggedAttribute[] controlSequence;

	private readonly TaggedRequest[] reqSequence;

	private readonly TaggedContentInfo[] cmsSequence;

	private readonly OtherMsg[] otherMsgSequence;

	public PkiData(TaggedAttribute[] controlSequence, TaggedRequest[] reqSequence, TaggedContentInfo[] cmsSequence, OtherMsg[] otherMsgSequence) {
		this.controlSequence = Copy(controlSequence);
		this.reqSequence = Copy(reqSequence);
		this.cmsSequence = Copy(cmsSequence);
		this.otherMsgSequence = Copy(otherMsgSequence);
	}

	private PkiData(Asn1Sequence seq) {
		if (seq.Count != 4) {
			throw new System.ArgumentException("Sequence not 4 elements.");
		}
		Asn1Sequence s = ((Asn1Sequence)seq.GetObjectAt(0));
		controlSequence = new TaggedAttribute[s.Count];
		for (int t = 0; t < controlSequence.Length; t++) {
			controlSequence[t] = TaggedAttribute.GetInstance(s.GetObjectAt(t));
		}
		s = ((Asn1Sequence)seq.GetObjectAt(1));
		reqSequence = new TaggedRequest[s.Count];
		for (int t = 0; t < reqSequence.Length; t++) {
			reqSequence[t] = TaggedRequest.GetInstance(s.GetObjectAt(t));
		}
		s = ((Asn1Sequence)seq.GetObjectAt(2));
		cmsSequence = new TaggedContentInfo[s.Count];
		for (int t = 0; t < cmsSequence.Length; t++) {
			cmsSequence[t] = TaggedContentInfo.GetInstance(s.GetObjectAt(t));
		}
		s = ((Asn1Sequence)seq.GetObjectAt(3));
		otherMsgSequence = new OtherMsg[s.Count];
		for (int t = 0; t < otherMsgSequence.Length; t++) {
			otherMsgSequence[t] = OtherMsg.GetInstance(s.GetObjectAt(t));
		}
	}

	public static PkiData GetInstance(object src) {
		if (src is PkiData) {
			return (PkiData)src;
		}
		if (src != null) {
			return new PkiData(Asn1Sequence.GetInstance(src));
		}
		return null;
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(new Asn1Encodable[] { new DerSequence(controlSequence), new DerSequence(reqSequence), new DerSequence(cmsSequence), new DerSequence(otherMsgSequence) });
	}

	public virtual TaggedAttribute[] ControlSequence {
		get {
			return Copy(controlSequence);
		}
	}

	private TaggedAttribute[] Copy(TaggedAttribute[] taggedAtts) {
		TaggedAttribute[] tmp = new TaggedAttribute[taggedAtts.Length];
		JavaSystem.Arraycopy(taggedAtts, 0, tmp, 0, tmp.Length);
		return tmp;
	}

	public virtual TaggedRequest[] ReqSequence {
		get {
			return Copy(reqSequence);
		}
	}

	private TaggedRequest[] Copy(TaggedRequest[] taggedReqs) {
		TaggedRequest[] tmp = new TaggedRequest[taggedReqs.Length];
		JavaSystem.Arraycopy(taggedReqs, 0, tmp, 0, tmp.Length);
		return tmp;
	}

	public virtual TaggedContentInfo[] CmsSequence {
		get {
			return Copy(cmsSequence);
		}
	}

	private TaggedContentInfo[] Copy(TaggedContentInfo[] taggedConts) {
		TaggedContentInfo[] tmp = new TaggedContentInfo[taggedConts.Length];
		JavaSystem.Arraycopy(taggedConts, 0, tmp, 0, tmp.Length);
		return tmp;
	}

	public virtual OtherMsg[] OtherMsgSequence {
		get {
			return Copy(otherMsgSequence);
		}
	}

	private OtherMsg[] Copy(OtherMsg[] otherMsgs) {
		OtherMsg[] tmp = new OtherMsg[otherMsgs.Length];
		JavaSystem.Arraycopy(otherMsgs, 0, tmp, 0, tmp.Length);
		return tmp;
	}
}
