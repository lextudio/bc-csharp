namespace Org.BouncyCastle.Asn1.Ess;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using PolicyInformation = Org.BouncyCastle.Asn1.X509.PolicyInformation;

public partial class SigningCertificate : Asn1Encodable {
	internal Asn1Sequence certs;

	internal Asn1Sequence policies;

	public static SigningCertificate GetInstance(object o) {
		if (o is SigningCertificate) {
			return (SigningCertificate)o;
		}
		else if (o != null) {
			return new SigningCertificate(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private SigningCertificate(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.certs = Asn1Sequence.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			this.policies = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		}
	}

	public SigningCertificate(EssCertID cert) {
		this.certs = new DerSequence(cert);
	}

	public SigningCertificate(EssCertID[] certs) : this(certs, null) {
	}

	public SigningCertificate(EssCertID[] certs, PolicyInformation[] policies) {
		this.certs = new DerSequence(certs);
		if (policies != null) {
			this.policies = new DerSequence(policies);
		}
	}

	public virtual EssCertID[] Certs {
		get {
			EssCertID[] cs = new EssCertID[certs.Count];
			for (int i = 0; i != certs.Count; i++) {
				cs[i] = EssCertID.GetInstance(certs.GetObjectAt(i));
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
	/// SigningCertificate ::=  SEQUENCE {
	///      certs        SEQUENCE OF ESSCertID,
	///      policies     SEQUENCE OF PolicyInformation OPTIONAL
	/// }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		return policies == null ? new DerSequence(certs) : new DerSequence(certs, policies);
	}
}
