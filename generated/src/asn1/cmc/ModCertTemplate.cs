namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using CertTemplate = Org.BouncyCastle.Asn1.Crmf.CertTemplate;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// id-cmc-modCertTemplate OBJECT IDENTIFIER ::= {id-cmc 31}
///
/// ModCertTemplate ::= SEQUENCE {
///    pkiDataReference             BodyPartPath,
///    certReferences               BodyPartList,
///    replace                      BOOLEAN DEFAULT TRUE,
///    certTemplate                 CertTemplate
/// }
/// </code>
/// </summary>
public partial class ModCertTemplate : Asn1Encodable {
	private readonly BodyPartPath pkiDataReference;

	private readonly BodyPartList certReferences;

	private readonly bool replace;

	private readonly CertTemplate certTemplate;

	public ModCertTemplate(BodyPartPath pkiDataReference, BodyPartList certReferences, bool replace, CertTemplate certTemplate) {
		this.pkiDataReference = pkiDataReference;
		this.certReferences = certReferences;
		this.replace = replace;
		this.certTemplate = certTemplate;
	}

	private ModCertTemplate(Asn1Sequence seq) {
		if (seq.Count != 4 && seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.pkiDataReference = BodyPartPath.GetInstance(seq.GetObjectAt(0));
		this.certReferences = BodyPartList.GetInstance(seq.GetObjectAt(1));
		if (seq.Count == 4) {
			this.replace = DerBoolean.GetInstance(seq.GetObjectAt(2)).IsTrue;
			this.certTemplate = CertTemplate.GetInstance(seq.GetObjectAt(3));
		}
		else {
			this.replace = true;
			this.certTemplate = CertTemplate.GetInstance(seq.GetObjectAt(2));
		}
	}

	public static ModCertTemplate GetInstance(object o) {
		if (o is ModCertTemplate) {
			return (ModCertTemplate)o;
		}
		if (o != null) {
			return new ModCertTemplate(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual BodyPartPath PkiDataReference {
		get {
			return pkiDataReference;
		}
	}

	public virtual BodyPartList CertReferences {
		get {
			return certReferences;
		}
	}

	public virtual bool IsReplacingFields {
		get {
			return replace;
		}
	}

	public virtual CertTemplate CertTemplate {
		get {
			return certTemplate;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(pkiDataReference);
		v.Add(certReferences);
		if (!replace) {
			v.Add(DerBoolean.GetInstance(replace));
		}
		v.Add(certTemplate);
		return new DerSequence(v);
	}
}
