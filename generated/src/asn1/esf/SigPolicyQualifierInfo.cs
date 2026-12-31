namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class SigPolicyQualifierInfo : Asn1Encodable {
	private DerObjectIdentifier sigPolicyQualifierId;

	private Asn1Encodable sigQualifier;

	public SigPolicyQualifierInfo(DerObjectIdentifier sigPolicyQualifierId, Asn1Encodable sigQualifier) {
		this.sigPolicyQualifierId = sigPolicyQualifierId;
		this.sigQualifier = sigQualifier;
	}

	private SigPolicyQualifierInfo(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		sigPolicyQualifierId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		sigQualifier = seq.GetObjectAt(1);
	}

	public static SigPolicyQualifierInfo GetInstance(object obj) {
		if (obj is SigPolicyQualifierInfo) {
			return (SigPolicyQualifierInfo)obj;
		}
		else if (obj != null) {
			return new SigPolicyQualifierInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerObjectIdentifier SigPolicyQualifierId {
		get {
			return new DerObjectIdentifier(sigPolicyQualifierId.Id);
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1Object SigQualifier {
		get {
			return (global::Org.BouncyCastle.Asn1.Asn1Object)(sigQualifier);
		}
	}

	/// <summary>
	/// <code>
	/// SigPolicyQualifierInfo ::= SEQUENCE {
	///    sigPolicyQualifierId SigPolicyQualifierId,
	///    sigQualifier ANY DEFINED BY sigPolicyQualifierId }
	///
	/// SigPolicyQualifierId ::= OBJECT IDENTIFIER
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(sigPolicyQualifierId);
		v.Add(sigQualifier);
		return new DerSequence(v);
	}
}
