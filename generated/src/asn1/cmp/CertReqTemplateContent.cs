namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// GenMsg:    {id-it 19}, &lt; absent &gt;
/// GenRep:    {id-it 19}, CertReqTemplateContent | &lt; absent &gt;
/// </summary>
/// <remarks>
/// <para>
/// CertReqTemplateValue  ::= CertReqTemplateContent
/// </para><para>
/// CertReqTemplateContent ::= SEQUENCE {
/// certTemplate           CertTemplate,
/// keySpec                Controls OPTIONAL }
/// </para><para>
/// Controls  ::= SEQUENCE SIZE (1..MAX) OF AttributeTypeAndValue</para>
/// </remarks>
public partial class CertReqTemplateContent : Asn1Encodable {
	private readonly global::Org.BouncyCastle.Asn1.Crmf.CertTemplate certTemplate;

	private readonly Asn1Sequence keySpec;

	private CertReqTemplateContent(Asn1Sequence seq) {
		if (seq.Count != 1 && seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 1 or 2");
		}
		certTemplate = global::Org.BouncyCastle.Asn1.Crmf.CertTemplate.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			keySpec = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		}
		else {
			keySpec = null;
		}
	}

	public CertReqTemplateContent(global::Org.BouncyCastle.Asn1.Crmf.CertTemplate certTemplate, Asn1Sequence keySpec) {
		this.certTemplate = certTemplate;
		this.keySpec = keySpec;
	}

	public static CertReqTemplateContent GetInstance(object o) {
		if (o is CertReqTemplateContent) {
			return (CertReqTemplateContent)o;
		}
		else if (o != null) {
			return new CertReqTemplateContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual global::Org.BouncyCastle.Asn1.Crmf.CertTemplate CertTemplate {
		get {
			return certTemplate;
		}
	}

	public virtual Asn1Sequence KeySpec {
		get {
			return keySpec;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(certTemplate);
		if (keySpec != null) {
			v.Add(keySpec);
		}
		return new DerSequence(v);
	}
}
