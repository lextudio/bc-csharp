namespace Org.BouncyCastle.Asn1.Ess;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using PolicyInformation = Org.BouncyCastle.Asn1.X509.PolicyInformation;

public partial class SigningCertificateV2 : Asn1Encodable {
	internal Asn1Sequence certs;

	internal Asn1Sequence policies;

	public static SigningCertificateV2 GetInstance(object o) {
		if (o is SigningCertificateV2) {
			return (SigningCertificateV2)o;
		}
		else if (o != null) {
			return new SigningCertificateV2(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private SigningCertificateV2(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.certs = Asn1Sequence.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			this.policies = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		}
	}

	public SigningCertificateV2(EssCertIDv2 cert) {
		this.certs = new DerSequence(cert);
	}

	public SigningCertificateV2(EssCertIDv2[] certs) : this(certs, null) {
	}

	public SigningCertificateV2(EssCertIDv2[] certs, PolicyInformation[] policies) {
		this.certs = new DerSequence(certs);
		if (policies != null) {
			this.policies = new DerSequence(policies);
		}
	}

	public virtual EssCertIDv2[] Certs {
		get {
			EssCertIDv2[] cs = new EssCertIDv2[certs.Count];
			for (int i = 0; i != certs.Count; i++) {
				cs[i] = EssCertIDv2.GetInstance(certs.GetObjectAt(i));
			}
			return cs;
		}
	}

	public virtual PolicyInformation[] Policies {
		get {
			if (policies == null) {
				return null;
			}
			PolicyInformation[] ps = new PolicyInformation[policies.Count];
			for (int i = 0; i != policies.Count; i++) {
				ps[i] = PolicyInformation.GetInstance(policies.GetObjectAt(i));
			}
			return ps;
		}
	}

	/// <summary>
	/// <code>
	/// SigningCertificateV2 ::=  SEQUENCE {
	///      certs        SEQUENCE OF ESSCertIDv2,
	///      policies     SEQUENCE OF PolicyInformation OPTIONAL
	/// }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		return policies == null ? new DerSequence(certs) : new DerSequence(certs, policies);
	}
}
