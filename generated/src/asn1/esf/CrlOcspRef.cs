namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/*
 * <pre>
 * CrlOcspRef ::= SEQUENCE {
 *     crlids [0] CRLListID OPTIONAL,
 *     ocspids [1] OcspListID OPTIONAL,
 *     otherRev [2] OtherRevRefs OPTIONAL
 * }
 * </pre>
 */
public partial class CrlOcspRef : Asn1Encodable {
	private CrlListID crlids;

	private OcspListID ocspids;

	private OtherRevRefs otherRev;

	public static CrlOcspRef GetInstance(object obj) {
		if (obj is CrlOcspRef) {
			return (CrlOcspRef)obj;
		}
		else if (obj != null) {
			return new CrlOcspRef(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private CrlOcspRef(Asn1Sequence seq) {
		Enumeration<object> e = seq.GetObjects();
		int lastTagNo = -1;
		while (e.HasMoreElements()) {
			Asn1TaggedObject o = Asn1TaggedObject.GetContextInstance(e.NextElement());
			if (o.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + o.TagNo + "] repeated or out of order");
			}
			lastTagNo = o.TagNo;
			switch (o.TagNo) {
			case 0:
				this.crlids = CrlListID.GetInstance(o.GetExplicitBaseObject());
				break;
			case 1:
				this.ocspids = OcspListID.GetInstance(o.GetExplicitBaseObject());
				break;
			case 2:
				this.otherRev = OtherRevRefs.GetInstance(o.GetExplicitBaseObject());
				break;
			default:
				throw new System.ArgumentException("illegal tag");
			}
		}
	}

	public CrlOcspRef(CrlListID crlids, OcspListID ocspids, OtherRevRefs otherRev) {
		this.crlids = crlids;
		this.ocspids = ocspids;
		this.otherRev = otherRev;
	}

	public virtual CrlListID CrlIDs {
		get {
			return this.crlids;
		}
	}

	public virtual OcspListID OcspIDs {
		get {
			return this.ocspids;
		}
	}

	public virtual OtherRevRefs OtherRev {
		get {
			return this.otherRev;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		if (null != this.crlids) {
			v.Add(new DerTaggedObject(true, 0, this.crlids.ToAsn1Object()));
		}
		if (null != this.ocspids) {
			v.Add(new DerTaggedObject(true, 1, this.ocspids.ToAsn1Object()));
		}
		if (null != this.otherRev) {
			v.Add(new DerTaggedObject(true, 2, this.otherRev.ToAsn1Object()));
		}
		return new DerSequence(v);
	}
}
