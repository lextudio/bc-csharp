namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>RFC 5990 GenericHybridParameters class.</summary>
/// <remarks>
/// <code>
/// GenericHybridParameters ::= SEQUENCE {
///    kem  KeyEncapsulationMechanism,
///    dem  DataEncapsulationMechanism
/// }
///
/// KeyEncapsulationMechanism ::= AlgorithmIdentifier {{KEMAlgorithms}}
/// DataEncapsulationMechanism ::= AlgorithmIdentifier {{DEMAlgorithms}}
/// </code>
/// </remarks>
public partial class GenericHybridParameters : Asn1Encodable {
	private readonly AlgorithmIdentifier kem;

	private readonly AlgorithmIdentifier dem;

	private GenericHybridParameters(Asn1Sequence sequence) {
		if (sequence.Count != 2) {
			throw new System.ArgumentException("ASN.1 SEQUENCE should be of length 2");
		}
		this.kem = AlgorithmIdentifier.GetInstance(sequence.GetObjectAt(0));
		this.dem = AlgorithmIdentifier.GetInstance(sequence.GetObjectAt(1));
	}

	public GenericHybridParameters(AlgorithmIdentifier kem, AlgorithmIdentifier dem) {
		this.kem = kem;
		this.dem = dem;
	}

	public static GenericHybridParameters GetInstance(object o) {
		if (o is GenericHybridParameters) {
			return (GenericHybridParameters)o;
		}
		else if (o != null) {
			return new GenericHybridParameters(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier Dem {
		get {
			return dem;
		}
	}

	public virtual AlgorithmIdentifier Kem {
		get {
			return kem;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(kem, dem);
	}
}
