namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// OcspResponsesID ::= SEQUENCE {
///    ocspIdentifier OcspIdentifier,
///    ocspRepHash OtherHash OPTIONAL
/// }
/// </code>
/// </summary>
public partial class OcspResponsesID : Asn1Encodable {
	private global::Org.BouncyCastle.Asn1.Esf.OcspIdentifier ocspIdentifier;

	private OtherHash ocspRepHash;

	public static OcspResponsesID GetInstance(object obj) {
		if (obj is OcspResponsesID) {
			return (OcspResponsesID)obj;
		}
		else if (obj != null) {
			return new OcspResponsesID(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private OcspResponsesID(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.ocspIdentifier = global::Org.BouncyCastle.Asn1.Esf.OcspIdentifier.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			this.ocspRepHash = OtherHash.GetInstance(seq.GetObjectAt(1));
		}
	}

	public OcspResponsesID(global::Org.BouncyCastle.Asn1.Esf.OcspIdentifier ocspIdentifier) : this(ocspIdentifier, null) {
	}

	public OcspResponsesID(global::Org.BouncyCastle.Asn1.Esf.OcspIdentifier ocspIdentifier, OtherHash ocspRepHash) {
		this.ocspIdentifier = ocspIdentifier;
		this.ocspRepHash = ocspRepHash;
	}

	public virtual global::Org.BouncyCastle.Asn1.Esf.OcspIdentifier OcspIdentifier {
		get {
			return this.ocspIdentifier;
		}
	}

	public virtual OtherHash OcspRepHash {
		get {
			return this.ocspRepHash;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(this.ocspIdentifier);
		if (null != this.ocspRepHash) {
			v.Add(this.ocspRepHash);
		}
		return new DerSequence(v);
	}
}
