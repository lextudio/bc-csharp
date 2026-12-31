namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// id-cmc-lraPOPWitness OBJECT IDENTIFIER ::= {id-cmc 11}
///
/// LraPopWitness ::= SEQUENCE {
///     pkiDataBodyid   BodyPartID,
///     bodyIds         SEQUENCE OF BodyPartID
/// }
/// </code>
/// </summary>
public partial class LraPopWitness : Asn1Encodable {
	private readonly BodyPartID pkiDataBodyid;

	private readonly Asn1Sequence bodyIds;

	public LraPopWitness(BodyPartID pkiDataBodyid, Asn1Sequence bodyIds) {
		this.pkiDataBodyid = pkiDataBodyid;
		this.bodyIds = bodyIds;
	}

	private LraPopWitness(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.pkiDataBodyid = BodyPartID.GetInstance(seq.GetObjectAt(0));
		this.bodyIds = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
	}

	public static LraPopWitness GetInstance(object o) {
		if (o is LraPopWitness) {
			return (LraPopWitness)o;
		}
		if (o != null) {
			return new LraPopWitness(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual BodyPartID PkiDataBodyid {
		get {
			return pkiDataBodyid;
		}
	}

	public virtual BodyPartID[] BodyIds {
		get {
			BodyPartID[] rv = new BodyPartID[bodyIds.Count];
			for (int i = 0; i != bodyIds.Count; i++) {
				rv[i] = BodyPartID.GetInstance(bodyIds.GetObjectAt(i));
			}
			return rv;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(pkiDataBodyid, bodyIds);
	}
}
