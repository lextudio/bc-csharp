namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DLSequence = Org.BouncyCastle.Asn1.DLSequence;
using DLTaggedObject = Org.BouncyCastle.Asn1.DLTaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class SafeBag : Asn1Encodable {
	private DerObjectIdentifier bagId;

	private Asn1Encodable bagValue;

	private Asn1Set bagAttributes;

	public SafeBag(DerObjectIdentifier oid, Asn1Encodable obj) {
		this.bagId = oid;
		this.bagValue = obj;
		this.bagAttributes = null;
	}

	public SafeBag(DerObjectIdentifier oid, Asn1Encodable obj, Asn1Set bagAttributes) {
		this.bagId = oid;
		this.bagValue = obj;
		this.bagAttributes = bagAttributes;
	}

	private SafeBag(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.bagId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		this.bagValue = Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.CONTEXT_SPECIFIC, 0).GetExplicitBaseObject();
		if (seq.Count == 3) {
			this.bagAttributes = Asn1Set.GetInstance(seq.GetObjectAt(2));
		}
	}

	public static SafeBag GetInstance(object obj) {
		if (obj is SafeBag) {
			return (SafeBag)obj;
		}
		if (obj != null) {
			return new SafeBag(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerObjectIdentifier BagID {
		get {
			return bagId;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1Object BagValue {
		get {
			return (global::Org.BouncyCastle.Asn1.Asn1Object)(bagValue);
		}
	}

	public virtual Asn1Set BagAttributes {
		get {
			return bagAttributes;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(bagId);
		v.Add(new DLTaggedObject(true, 0, bagValue));
		if (bagAttributes != null) {
			v.Add(bagAttributes);
		}
		return new DLSequence(v);
	}
}
