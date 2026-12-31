namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// CRLListID ::= SEQUENCE {
///     crls SEQUENCE OF CrlValidatedID }
/// </code>
/// </summary>
public partial class CrlListID : Asn1Encodable {
	private Asn1Sequence crls;

	public static CrlListID GetInstance(object obj) {
		if (obj is CrlListID) {
			return (CrlListID)obj;
		}
		else if (obj != null) {
			return new CrlListID(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private CrlListID(Asn1Sequence seq) {
		if (seq.Count != 1) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.crls = Asn1Sequence.GetInstance(seq.GetObjectAt(0));
		Enumeration<object> e = this.crls.Objects;
		while (e.HasMoreElements()) {
			CrlValidatedID.GetInstance(e.NextElement());
		}
	}

	public CrlListID(CrlValidatedID[] crls) {
		this.crls = new DerSequence(crls);
	}

	public virtual CrlValidatedID[] Crls {
		get {
			CrlValidatedID[] result = new CrlValidatedID[this.crls.Count];
			for (int idx = 0; idx < result.Length; idx++) {
				result[idx] = CrlValidatedID.GetInstance(this.crls.GetObjectAt(idx));
			}
			return result;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(this.crls);
	}
}
