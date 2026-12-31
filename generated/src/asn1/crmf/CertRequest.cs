namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class CertRequest : Asn1Encodable {
	private DerInteger certReqId;

	private global::Org.BouncyCastle.Asn1.Crmf.CertTemplate certTemplate;

	private global::Org.BouncyCastle.Asn1.Crmf.Controls controls;

	private CertRequest(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		certReqId = new DerInteger(DerInteger.GetInstance(seq.GetObjectAt(0)).Value);
		certTemplate = global::Org.BouncyCastle.Asn1.Crmf.CertTemplate.GetInstance(seq.GetObjectAt(1));
		if (seq.Count > 2) {
			controls = global::Org.BouncyCastle.Asn1.Crmf.Controls.GetInstance(seq.GetObjectAt(2));
		}
	}

	public CertRequest(int certReqId, global::Org.BouncyCastle.Asn1.Crmf.CertTemplate certTemplate, global::Org.BouncyCastle.Asn1.Crmf.Controls controls) : this(DerInteger.ValueOf(certReqId), certTemplate, controls) {
	}

	public CertRequest(DerInteger certReqId, global::Org.BouncyCastle.Asn1.Crmf.CertTemplate certTemplate, global::Org.BouncyCastle.Asn1.Crmf.Controls controls) {
		this.certReqId = certReqId;
		this.certTemplate = certTemplate;
		this.controls = controls;
	}

	public static CertRequest GetInstance(object o) {
		if (o is CertRequest) {
			return (CertRequest)o;
		}
		else if (o != null) {
			return new CertRequest(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerInteger CertReqID {
		get {
			return certReqId;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Crmf.CertTemplate CertTemplate {
		get {
			return certTemplate;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Crmf.Controls Controls {
		get {
			return controls;
		}
	}

	/// <summary>
	/// <code>
	/// CertRequest ::= SEQUENCE {
	///                      certReqId     INTEGER,          -- ID for matching request and reply
	///                      certTemplate  CertTemplate,  -- Selected fields of cert to be issued
	///                      controls      Controls OPTIONAL }   -- Attributes affecting issuance
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(certReqId);
		v.Add(certTemplate);
		if (controls != null) {
			v.Add(controls);
		}
		return new DerSequence(v);
	}
}
