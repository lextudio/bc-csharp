namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///    BodyPartPath ::= SEQUENCE SIZE (1..MAX) OF BodyPartID
/// </code>
/// </summary>
public partial class BodyPartPath : Asn1Encodable {
	private readonly BodyPartID[] bodyPartIDs;

	public static BodyPartPath GetInstance(object obj) {
		if (obj is BodyPartPath) {
			return (BodyPartPath)obj;
		}
		if (obj != null) {
			return new BodyPartPath(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static BodyPartPath GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Construct a BodyPartPath object containing one BodyPartID.</summary>
	/// <param name="bodyPartID">the BodyPartID to be contained.</param>
	public BodyPartPath(BodyPartID bodyPartID) {
		this.bodyPartIDs = new BodyPartID[] { bodyPartID };
	}

	public BodyPartPath(BodyPartID[] bodyPartIDs) {
		this.bodyPartIDs = Utils.Clone(bodyPartIDs);
	}

	private BodyPartPath(Asn1Sequence seq) {
		this.bodyPartIDs = Utils.ToBodyPartIDArray(seq);
	}

	public virtual BodyPartID[] BodyPartIDs {
		get {
			return Utils.Clone(bodyPartIDs);
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(bodyPartIDs);
	}
}
