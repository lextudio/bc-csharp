namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// OcspListID ::=  SEQUENCE {
///    ocspResponses  SEQUENCE OF OcspResponsesID
/// }
/// </code>
/// </summary>
public partial class OcspListID : Asn1Encodable {
	private Asn1Sequence ocspResponses;

	public static OcspListID GetInstance(object obj) {
		if (obj is OcspListID) {
			return (OcspListID)obj;
		}
		else if (obj != null) {
			return new OcspListID(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private OcspListID(Asn1Sequence seq) {
		if (seq.Count != 1) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.ocspResponses = (Asn1Sequence)seq.GetObjectAt(0);
		Enumeration<object> e = this.ocspResponses.Objects;
		while (e.HasMoreElements()) {
			OcspResponsesID.GetInstance(e.NextElement());
		}
	}

	public OcspListID(OcspResponsesID[] ocspResponses) {
		this.ocspResponses = new DerSequence(ocspResponses);
	}

	public virtual OcspResponsesID[] OcspResponses {
		get {
			OcspResponsesID[] result = new OcspResponsesID[this.ocspResponses.Count];
			for (int idx = 0; idx < result.Length; idx++) {
				result[idx] = OcspResponsesID.GetInstance(this.ocspResponses.GetObjectAt(idx));
			}
			return result;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(this.ocspResponses);
	}
}
