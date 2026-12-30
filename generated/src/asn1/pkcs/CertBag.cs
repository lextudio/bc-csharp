namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class CertBag : Asn1Encodable {
	private DerObjectIdentifier certId;

	private Asn1Encodable certValue;

	private CertBag(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.certId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		this.certValue = Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.CONTEXT_SPECIFIC, 0).GetExplicitBaseObject();
	}

	public CertBag(DerObjectIdentifier certId, Asn1Encodable certValue) {
		this.certId = certId;
		this.certValue = certValue;
	}

	public static CertBag GetInstance(object o) {
		if (o is CertBag) {
			return (CertBag)o;
		}
		else if (o != null) {
			return new CertBag(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerObjectIdentifier CertID {
		get {
			return certId;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1Object CertValue {
		get {
			return (global::Org.BouncyCastle.Asn1.Asn1Object)(certValue);
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(certId, new DerTaggedObject(0, certValue));
	}
}
