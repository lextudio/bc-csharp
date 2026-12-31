namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using ReasonFlags = Org.BouncyCastle.Asn1.X509.ReasonFlags;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// <code>
/// id-cmc-getCRL OBJECT IDENTIFIER ::= {id-cmc 16}
///
/// GetCRL ::= SEQUENCE {
///    issuerName    Name,
///    cRLName       GeneralName OPTIONAL,
///    time          GeneralizedTime OPTIONAL,
///    reasons       ReasonFlags OPTIONAL }
/// </code>
/// </summary>
public partial class GetCrl : Asn1Encodable {
	private readonly X500Name issuerName;

	private GeneralName cRLName;

	private Asn1GeneralizedTime time;

	private ReasonFlags reasons;

	public GetCrl(X500Name issuerName, GeneralName cRLName, Asn1GeneralizedTime time, ReasonFlags reasons) {
		this.issuerName = issuerName;
		this.cRLName = cRLName;
		this.time = time;
		this.reasons = reasons;
	}

	private GetCrl(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 4) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.issuerName = X500Name.GetInstance(seq.GetObjectAt(0));
		int index = 1;
		if (seq.Count > index && seq.GetObjectAt(index).ToAsn1Object() is Asn1TaggedObject) {
			this.cRLName = GeneralName.GetInstance(seq.GetObjectAt(index++));
		}
		if (seq.Count > index && seq.GetObjectAt(index).ToAsn1Object() is Asn1GeneralizedTime) {
			this.time = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(index++));
		}
		if (seq.Count > index && seq.GetObjectAt(index).ToAsn1Object() is DerBitString) {
			this.reasons = new ReasonFlags(DerBitString.GetInstance(seq.GetObjectAt(index++)));
		}
		if (index != seq.Count) {
			throw new System.ArgumentException("incorrect sequence size");
		}
	}

	public static GetCrl GetInstance(object o) {
		if (o is GetCrl) {
			return (GetCrl)o;
		}
		if (o != null) {
			return new GetCrl(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual X500Name IssuerName {
		get {
			return issuerName;
		}
	}

	public virtual GeneralName GetcRLName() {
		return cRLName;
	}

	public virtual Asn1GeneralizedTime Time {
		get {
			return time;
		}
	}

	public virtual ReasonFlags Reasons {
		get {
			return reasons;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(issuerName);
		if (cRLName != null) {
			v.Add(cRLName);
		}
		if (time != null) {
			v.Add(time);
		}
		if (reasons != null) {
			v.Add(reasons);
		}
		return new DerSequence(v);
	}
}
