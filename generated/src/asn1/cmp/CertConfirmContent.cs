namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;

/// <summary>CertConfirmContent ::= SEQUENCE OF CertStatus</summary>
public partial class CertConfirmContent : Asn1Encodable {
	private readonly Asn1Sequence content;

	private CertConfirmContent(Asn1Sequence seq) {
		content = seq;
	}

	public static CertConfirmContent GetInstance(object o) {
		if (o is CertConfirmContent) {
			return (CertConfirmContent)o;
		}
		if (o != null) {
			return new CertConfirmContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual CertStatus[] ToCertStatusArray() {
		CertStatus[] result = new CertStatus[content.Count];
		for (int i = 0; i != result.Length; i++) {
			result[i] = CertStatus.GetInstance(content.GetObjectAt(i));
		}
		return result;
	}

	/// <summary>
	/// <code>
	/// CertConfirmContent ::= SEQUENCE OF CertStatus
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
