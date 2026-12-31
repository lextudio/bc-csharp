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
///      id-cmc-decryptedPOP OBJECT IDENTIFIER ::= {id-cmc 10}
///
///       DecryptedPOP ::= SEQUENCE {
///            bodyPartID      BodyPartID,
///            thePOPAlgID     AlgorithmIdentifier,
///            thePOP          OCTET STRING
///       }
/// </code>
/// </summary>
public partial class DecryptedPop : Asn1Encodable {
	private readonly BodyPartID bodyPartID;

	private readonly AlgorithmIdentifier thePOPAlgID;

	private readonly byte[] thePOP;

	public DecryptedPop(BodyPartID bodyPartID, AlgorithmIdentifier thePOPAlgID, byte[] thePOP) {
		this.bodyPartID = bodyPartID;
		this.thePOPAlgID = thePOPAlgID;
		this.thePOP = Arrays.Clone(thePOP);
	}

	private DecryptedPop(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.bodyPartID = BodyPartID.GetInstance(seq.GetObjectAt(0));
		this.thePOPAlgID = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		this.thePOP = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(2)).Octets);
	}

	public static DecryptedPop GetInstance(object o) {
		if (o is DecryptedPop) {
			return (DecryptedPop)o;
		}
		if (o != null) {
			return new DecryptedPop(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual BodyPartID BodyPartID {
		get {
			return bodyPartID;
		}
	}

	public virtual AlgorithmIdentifier ThePOPAlgID {
		get {
			return thePOPAlgID;
		}
	}

	public virtual byte[] ThePOP {
		get {
			return Arrays.Clone(thePOP);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(bodyPartID);
		v.Add(thePOPAlgID);
		v.Add(new DerOctetString(thePOP));
		return new DerSequence(v);
	}
}
