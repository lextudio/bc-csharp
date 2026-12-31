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
///      id-cmc-popLinkWitnessV2 OBJECT IDENTIFIER ::= { id-cmc 33 }
///      PopLinkWitnessV2 ::= SEQUENCE {
///           keyGenAlgorithm   AlgorithmIdentifier,
///           macAlgorithm      AlgorithmIdentifier,
///           witness           OCTET STRING
///      }
/// </code>
/// </summary>
public partial class PopLinkWitnessV2 : Asn1Encodable {
	private readonly AlgorithmIdentifier keyGenAlgorithm;

	private readonly AlgorithmIdentifier macAlgorithm;

	private readonly byte[] witness;

	public PopLinkWitnessV2(AlgorithmIdentifier keyGenAlgorithm, AlgorithmIdentifier macAlgorithm, byte[] witness) {
		this.keyGenAlgorithm = keyGenAlgorithm;
		this.macAlgorithm = macAlgorithm;
		this.witness = Arrays.Clone(witness);
	}

	private PopLinkWitnessV2(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.keyGenAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		this.macAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		this.witness = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(2)).Octets);
	}

	public static PopLinkWitnessV2 GetInstance(object o) {
		if (o is PopLinkWitnessV2) {
			return (PopLinkWitnessV2)o;
		}
		if (o != null) {
			return new PopLinkWitnessV2(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier KeyGenAlgorithm {
		get {
			return keyGenAlgorithm;
		}
	}

	public virtual AlgorithmIdentifier MacAlgorithm {
		get {
			return macAlgorithm;
		}
	}

	public virtual byte[] Witness {
		get {
			return Arrays.Clone(witness);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(keyGenAlgorithm);
		v.Add(macAlgorithm);
		v.Add(new DerOctetString(Witness));
		return new DerSequence(v);
	}
}
