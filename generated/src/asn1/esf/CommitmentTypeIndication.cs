namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class CommitmentTypeIndication : Asn1Encodable {
	private DerObjectIdentifier commitmentTypeId;

	private Asn1Sequence commitmentTypeQualifier;

	private CommitmentTypeIndication(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		commitmentTypeId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			commitmentTypeQualifier = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		}
	}

	public CommitmentTypeIndication(DerObjectIdentifier commitmentTypeId) {
		this.commitmentTypeId = commitmentTypeId;
	}

	public CommitmentTypeIndication(DerObjectIdentifier commitmentTypeId, Asn1Sequence commitmentTypeQualifier) {
		this.commitmentTypeId = commitmentTypeId;
		this.commitmentTypeQualifier = commitmentTypeQualifier;
	}

	public static CommitmentTypeIndication GetInstance(object obj) {
		if (obj == null || obj is CommitmentTypeIndication) {
			return (CommitmentTypeIndication)obj;
		}
		return new CommitmentTypeIndication(Asn1Sequence.GetInstance(obj));
	}

	public virtual DerObjectIdentifier CommitmentTypeID {
		get {
			return commitmentTypeId;
		}
	}

	public virtual Asn1Sequence CommitmentTypeQualifier {
		get {
			return commitmentTypeQualifier;
		}
	}

	/// <summary>
	/// <code>
	/// CommitmentTypeIndication ::= SEQUENCE {
	///      commitmentTypeId   CommitmentTypeIdentifier,
	///      commitmentTypeQualifier   SEQUENCE SIZE (1..MAX) OF
	///              CommitmentTypeQualifier OPTIONAL }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(commitmentTypeId);
		if (commitmentTypeQualifier != null) {
			v.Add(commitmentTypeQualifier);
		}
		return new DerSequence(v);
	}
}
