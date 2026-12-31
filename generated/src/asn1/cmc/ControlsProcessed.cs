namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// -- Inform follow on servers that one or more controls have already been
/// -- processed
///
/// id-cmc-controlProcessed OBJECT IDENTIFIER ::= {id-cmc 32}
///
/// ControlsProcessed ::= SEQUENCE {
///     bodyList              SEQUENCE SIZE(1..MAX) OF BodyPartReference
/// }
/// </code>
/// </summary>
public partial class ControlsProcessed : Asn1Encodable {
	private readonly Asn1Sequence bodyPartReferences;

	/// <summary>Construct a ControlsProcessed object containing one BodyPartReference.</summary>
	/// <param name="bodyPartRef">the BodyPartReference to be contained.</param>
	public ControlsProcessed(BodyPartReference bodyPartRef) {
		this.bodyPartReferences = new DerSequence(bodyPartRef);
	}

	public ControlsProcessed(BodyPartReference[] bodyList) {
		this.bodyPartReferences = new DerSequence(bodyList);
	}

	private ControlsProcessed(Asn1Sequence seq) {
		if (seq.Count != 1) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.bodyPartReferences = Asn1Sequence.GetInstance(seq.GetObjectAt(0));
	}

	public static ControlsProcessed GetInstance(object src) {
		if (src is ControlsProcessed) {
			return (ControlsProcessed)src;
		}
		else if (src != null) {
			return new ControlsProcessed(Asn1Sequence.GetInstance(src));
		}
		return null;
	}

	public virtual BodyPartReference[] BodyList {
		get {
			BodyPartReference[] tmp = new BodyPartReference[bodyPartReferences.Count];
			for (int i = 0; i != bodyPartReferences.Count; i++) {
				tmp[i] = BodyPartReference.GetInstance(bodyPartReferences.GetObjectAt(i));
			}
			return tmp;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(bodyPartReferences);
	}
}
