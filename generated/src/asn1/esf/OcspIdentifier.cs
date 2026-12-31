namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using ResponderID = Org.BouncyCastle.Asn1.Ocsp.ResponderID;

/// <summary>
/// <code>
/// OcspIdentifier ::= SEQUENCE {
///     ocspResponderID ResponderID, -- As in OCSP response data
///     producedAt GeneralizedTime -- As in OCSP response data
/// }
/// </code>
/// </summary>
public partial class OcspIdentifier : Asn1Encodable {
	private ResponderID ocspResponderID;

	private Asn1GeneralizedTime producedAt;

	public static OcspIdentifier GetInstance(object obj) {
		if (obj is OcspIdentifier) {
			return (OcspIdentifier)obj;
		}
		else if (obj != null) {
			return new OcspIdentifier(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private OcspIdentifier(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.ocspResponderID = ResponderID.GetInstance(seq.GetObjectAt(0));
		this.producedAt = (Asn1GeneralizedTime)seq.GetObjectAt(1);
	}

	public OcspIdentifier(ResponderID ocspResponderID, Asn1GeneralizedTime producedAt) {
		this.ocspResponderID = ocspResponderID;
		this.producedAt = producedAt;
	}

	public virtual ResponderID OcspResponderID {
		get {
			return this.ocspResponderID;
		}
	}

	public virtual Asn1GeneralizedTime ProducedAt {
		get {
			return this.producedAt;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(ocspResponderID, producedAt);
	}
}
