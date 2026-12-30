namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class PolicyInformation : Asn1Encodable {
	private DerObjectIdentifier policyIdentifier;

	private Asn1Sequence policyQualifiers;

	private PolicyInformation(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		policyIdentifier = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			policyQualifiers = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		}
	}

	public PolicyInformation(DerObjectIdentifier policyIdentifier) {
		this.policyIdentifier = policyIdentifier;
	}

	public PolicyInformation(DerObjectIdentifier policyIdentifier, Asn1Sequence policyQualifiers) {
		this.policyIdentifier = policyIdentifier;
		this.policyQualifiers = policyQualifiers;
	}

	public static PolicyInformation GetInstance(object obj) {
		if (obj == null || obj is PolicyInformation) {
			return (PolicyInformation)obj;
		}
		return new PolicyInformation(Asn1Sequence.GetInstance(obj));
	}

	public virtual DerObjectIdentifier PolicyIdentifier {
		get {
			return policyIdentifier;
		}
	}

	public virtual Asn1Sequence PolicyQualifiers {
		get {
			return policyQualifiers;
		}
	}

	/*
	 * <pre>
	 * PolicyInformation ::= SEQUENCE {
	 *      policyIdentifier   CertPolicyId,
	 *      policyQualifiers   SEQUENCE SIZE (1..MAX) OF
	 *              PolicyQualifierInfo OPTIONAL }
	 * </pre>
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(policyIdentifier);
		if (policyQualifiers != null) {
			v.Add(policyQualifiers);
		}
		return new DerSequence(v);
	}

	public override string ToString() {
		StringBuilder sb = new StringBuilder();
		sb.Append("Policy information: ");
		sb.Append(policyIdentifier);
		if (policyQualifiers != null) {
			StringBuilder p = new StringBuilder();
			for (int i = 0; i < policyQualifiers.Count; i++) {
				if (p.Length() != 0) {
					p.Append(", ");
				}
				p.Append(PolicyQualifierInfo.GetInstance(policyQualifiers.GetObjectAt(i)));
			}
			sb.Append("[");
			sb.Append(p);
			sb.Append("]");
		}
		return sb.ToString();
	}
}
