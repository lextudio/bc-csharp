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

/// <summary>CRL Bag for PKCS#12</summary>
public partial class CrlBag : Asn1Encodable {
	private DerObjectIdentifier crlId;

	private Asn1Encodable crlValue;

	private CrlBag(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.crlId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		this.crlValue = Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 0).ExplicitBaseObject;
	}

	public CrlBag(DerObjectIdentifier crlId, Asn1Encodable crlValue) {
		this.crlId = crlId;
		this.crlValue = crlValue;
	}

	public static CrlBag GetInstance(object o) {
		if (o is CrlBag) {
			return (CrlBag)o;
		}
		else if (o != null) {
			return new CrlBag(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerObjectIdentifier CrlID {
		get {
			return crlId;
		}
	}

	public virtual Asn1Encodable CrlValue {
		get {
			return crlValue;
		}
	}

	/// <summary>
	/// <code>
	/// CRLBag ::= SEQUENCE {
	/// crlId  BAG-TYPE.&amp;id ({CRLTypes}),
	/// crlValue  [0] EXPLICIT BAG-TYPE.&amp;Type ({CRLTypes}{&#64;crlId})
	/// }
	///
	/// x509CRL BAG-TYPE ::= {OCTET STRING IDENTIFIED BY {certTypes 1}
	/// -- DER-encoded X.509 CRL stored in OCTET STRING
	///
	/// CRLTypes BAG-TYPE ::= {
	/// x509CRL,
	/// ... -- For future extensions
	/// }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(crlId, new DerTaggedObject(0, crlValue));
	}
}
