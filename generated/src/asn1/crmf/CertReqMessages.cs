namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class CertReqMessages : Asn1Encodable {
	private Asn1Sequence content;

	private CertReqMessages(Asn1Sequence seq) {
		content = seq;
	}

	public CertReqMessages(CertReqMsg msg) {
		content = new DerSequence(msg);
	}

	public CertReqMessages(CertReqMsg[] msgs) {
		content = new DerSequence(msgs);
	}

	public static CertReqMessages GetInstance(object o) {
		if (o is CertReqMessages) {
			return (CertReqMessages)o;
		}
		if (o != null) {
			return new CertReqMessages(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual CertReqMsg[] ToCertReqMsgArray() {
		CertReqMsg[] result = new CertReqMsg[content.Count];
		for (int i = 0; i != result.Length; i++) {
			result[i] = CertReqMsg.GetInstance(content.GetObjectAt(i));
		}
		return result;
	}

	/// <summary>
	/// <code>
	/// CertReqMessages ::= SEQUENCE SIZE (1..MAX) OF CertReqMsg
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
