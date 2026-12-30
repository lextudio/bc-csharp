namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using CertificateList = Org.BouncyCastle.Asn1.X509.CertificateList;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 *  CRLAnnContent ::= SEQUENCE OF CertificateList
 */
public partial class CrlAnnContent : Asn1Encodable {
	private readonly Asn1Sequence content;

	private CrlAnnContent(Asn1Sequence seq) {
		content = seq;
	}

	public CrlAnnContent(CertificateList crl) {
		this.content = new DerSequence(crl);
	}

	public static CrlAnnContent GetInstance(object o) {
		if (o is CrlAnnContent) {
			return (CrlAnnContent)o;
		}
		if (o != null) {
			return new CrlAnnContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual CertificateList[] GetCertificateLists() {
		CertificateList[] result = new CertificateList[content.Count];
		for (int i = 0; i != result.Length; i++) {
			result[i] = CertificateList.GetInstance(content.GetObjectAt(i));
		}
		return result;
	}

	/*
	 * <pre>
	 * CRLAnnContent ::= SEQUENCE OF CertificateList
	 * </pre>
	 *
	 * @return a basic ASN.1 object representation.
	 */
	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
