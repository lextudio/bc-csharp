namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class SignaturePolicyId : Asn1Encodable {
	private DerObjectIdentifier sigPolicyId;

	private OtherHashAlgAndValue sigPolicyHash;

	private SigPolicyQualifiers sigPolicyQualifiers;

	public static SignaturePolicyId GetInstance(object obj) {
		if (obj is SignaturePolicyId) {
			return (SignaturePolicyId)obj;
		}
		else if (obj != null) {
			return new SignaturePolicyId(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private SignaturePolicyId(Asn1Sequence seq) {
		if (seq.Count != 2 && seq.Count != 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		sigPolicyId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		sigPolicyHash = OtherHashAlgAndValue.GetInstance(seq.GetObjectAt(1));
		if (seq.Count == 3) {
			sigPolicyQualifiers = SigPolicyQualifiers.GetInstance(seq.GetObjectAt(2));
		}
	}

	public SignaturePolicyId(DerObjectIdentifier sigPolicyIdentifier, OtherHashAlgAndValue sigPolicyHash) : this(sigPolicyIdentifier, sigPolicyHash, null) {
	}

	public SignaturePolicyId(DerObjectIdentifier sigPolicyId, OtherHashAlgAndValue sigPolicyHash, SigPolicyQualifiers sigPolicyQualifiers) {
		this.sigPolicyId = sigPolicyId;
		this.sigPolicyHash = sigPolicyHash;
		this.sigPolicyQualifiers = sigPolicyQualifiers;
	}

	public virtual DerObjectIdentifier SigPolicyId {
		get {
			return new DerObjectIdentifier(sigPolicyId.Id);
		}
	}

	public virtual OtherHashAlgAndValue SigPolicyHash {
		get {
			return sigPolicyHash;
		}
	}

	public virtual SigPolicyQualifiers SigPolicyQualifiers {
		get {
			return sigPolicyQualifiers;
		}
	}

	/// <summary>
	/// <code>
	/// SignaturePolicyId ::= SEQUENCE {
	///     sigPolicyId SigPolicyId,
	///     sigPolicyHash SigPolicyHash,
	///     sigPolicyQualifiers SEQUENCE SIZE (1..MAX) OF SigPolicyQualifierInfo OPTIONAL}
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(sigPolicyId);
		v.Add(sigPolicyHash);
		if (sigPolicyQualifiers != null) {
			v.Add(sigPolicyQualifiers);
		}
		return new DerSequence(v);
	}
}
