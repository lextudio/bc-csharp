namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///      id-cmc-identityProofV2 OBJECT IDENTIFIER ::= { id-cmc 34 }
///      identityProofV2 ::= SEQUENCE {
///          proofAlgID       AlgorithmIdentifier,
///          macAlgId         AlgorithmIdentifier,
///          witness          OCTET STRING
///      }
/// </code>
/// </summary>
public partial class IdentityProofV2 : Asn1Encodable {
	private readonly AlgorithmIdentifier proofAlgID;

	private readonly AlgorithmIdentifier macAlgId;

	private readonly byte[] witness;

	public IdentityProofV2(AlgorithmIdentifier proofAlgID, AlgorithmIdentifier macAlgId, byte[] witness) {
		this.proofAlgID = proofAlgID;
		this.macAlgId = macAlgId;
		this.witness = Arrays.Clone(witness);
	}

	private IdentityProofV2(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.proofAlgID = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		this.macAlgId = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		this.witness = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(2)).GetOctets());
	}

	public static IdentityProofV2 GetInstance(object o) {
		if (o is IdentityProofV2) {
			return (IdentityProofV2)o;
		}
		if (o != null) {
			return new IdentityProofV2(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier ProofAlgID {
		get {
			return proofAlgID;
		}
	}

	public virtual AlgorithmIdentifier MacAlgId {
		get {
			return macAlgId;
		}
	}

	public virtual byte[] GetWitness() {
		return Arrays.Clone(witness);
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(proofAlgID);
		v.Add(macAlgId);
		v.Add(new DerOctetString(GetWitness()));
		return new DerSequence(v);
	}
}
