namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///       RevReqContent ::= SEQUENCE OF RevDetails
/// </code>
/// </summary>
public partial class RevReqContent : Asn1Encodable {
	private readonly Asn1Sequence content;

	private RevReqContent(Asn1Sequence seq) {
		content = seq;
	}

	public RevReqContent(RevDetails revDetails) {
		this.content = new DerSequence(revDetails);
	}

	public RevReqContent(RevDetails[] revDetailsArray) {
		this.content = new DerSequence(revDetailsArray);
	}

	public static RevReqContent GetInstance(object o) {
		if (o is RevReqContent) {
			return (RevReqContent)o;
		}
		if (o != null) {
			return new RevReqContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual RevDetails[] ToRevDetailsArray() {
		RevDetails[] result = new RevDetails[content.Count];
		for (int i = 0; i != result.Length; i++) {
			result[i] = RevDetails.GetInstance(content.GetObjectAt(i));
		}
		return result;
	}

	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
