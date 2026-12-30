namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using CertTemplate = Org.BouncyCastle.Asn1.Crmf.CertTemplate;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using X509Extensions = Org.BouncyCastle.Asn1.X509.X509Extensions;

/*
 * <pre>
 * RevDetails ::= SEQUENCE {
 *          certDetails         CertTemplate,
 *          -- allows requester to specify as much as they can about
 *          -- the cert. for which revocation is requested
 *          -- (e.g., for cases in which serialNumber is not available)
 *          crlEntryDetails     Extensions       OPTIONAL
 *          -- requested crlEntryExtensions
 *      }
 * </pre>
 */
public partial class RevDetails : Asn1Encodable {
	private readonly CertTemplate certDetails;

	private Extensions crlEntryDetails;

	private RevDetails(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		certDetails = CertTemplate.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			crlEntryDetails = Extensions.GetInstance(seq.GetObjectAt(1));
		}
	}

	public RevDetails(CertTemplate certDetails) {
		this.certDetails = certDetails;
	}

	/*
	 * @param certDetails
	 * @param crlEntryDetails
	 * @deprecated use method taking Extensions
	 */
	public RevDetails(CertTemplate certDetails, X509Extensions crlEntryDetails) {
		this.certDetails = certDetails;
		this.crlEntryDetails = Extensions.GetInstance(crlEntryDetails.ToAsn1Object());
	}

	public RevDetails(CertTemplate certDetails, Extensions crlEntryDetails) {
		this.certDetails = certDetails;
		this.crlEntryDetails = crlEntryDetails;
	}

	public static RevDetails GetInstance(object o) {
		if (o is RevDetails) {
			return (RevDetails)o;
		}
		if (o != null) {
			return new RevDetails(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual CertTemplate CertDetails {
		get {
			return certDetails;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions CrlEntryDetails {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(crlEntryDetails);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(certDetails);
		if (crlEntryDetails != null) {
			v.Add(crlEntryDetails);
		}
		return new DerSequence(v);
	}
}
