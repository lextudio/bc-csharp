namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class SigPolicyQualifiers : Asn1Encodable {
	internal Asn1Sequence qualifiers;

	public static SigPolicyQualifiers GetInstance(object obj) {
		if (obj is SigPolicyQualifiers) {
			return (SigPolicyQualifiers)obj;
		}
		else if (obj is Asn1Sequence) {
			return new SigPolicyQualifiers(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private SigPolicyQualifiers(Asn1Sequence seq) {
		qualifiers = seq;
	}

	public SigPolicyQualifiers(SigPolicyQualifierInfo[] qualifierInfos) {
		qualifiers = new DerSequence(qualifierInfos);
	}

	/*
	 * Return the number of qualifier info elements present.
	 *
	 * @return number of elements present.
	 */
	public virtual int Size() {
		return qualifiers.Count;
	}

	/*
	 * Return the SigPolicyQualifierInfo at index i.
	 *
	 * @param i index of the info of interest
	 * @return the info at index i.
	 */
	public virtual SigPolicyQualifierInfo GetInfoAt(int i) {
		return SigPolicyQualifierInfo.GetInstance(qualifiers.GetObjectAt(i));
	}

	/*
	 * <pre>
	 * SigPolicyQualifiers ::= SEQUENCE SIZE (1..MAX) OF SigPolicyQualifierInfo
	 * </pre>
	 */
	public override Asn1Object ToAsn1Object() {
		return qualifiers;
	}
}
