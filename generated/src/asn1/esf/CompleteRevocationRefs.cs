namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// CompleteRevocationRefs ::= SEQUENCE OF CrlOcspRef
/// </code>
/// </summary>
public partial class CompleteRevocationRefs : Asn1Encodable {
	private Asn1Sequence crlOcspRefs;

	public static CompleteRevocationRefs GetInstance(object obj) {
		if (obj is CompleteRevocationRefs) {
			return (CompleteRevocationRefs)obj;
		}
		else if (obj != null) {
			return new CompleteRevocationRefs(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private CompleteRevocationRefs(Asn1Sequence seq) {
		Enumeration<object> seqEnum = seq.Objects;
		while (seqEnum.HasMoreElements()) {
			CrlOcspRef.GetInstance(seqEnum.NextElement());
		}
		this.crlOcspRefs = seq;
	}

	public CompleteRevocationRefs(CrlOcspRef[] crlOcspRefs) {
		this.crlOcspRefs = new DerSequence(crlOcspRefs);
	}

	public virtual CrlOcspRef[] CrlOcspRefs {
		get {
			CrlOcspRef[] result = new CrlOcspRef[this.crlOcspRefs.Count];
			for (int idx = 0; idx < result.Length; idx++) {
				result[idx] = CrlOcspRef.GetInstance(this.crlOcspRefs.GetObjectAt(idx));
			}
			return result;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return this.crlOcspRefs;
	}
}
