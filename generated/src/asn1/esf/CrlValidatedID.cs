namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// CrlValidatedID ::= SEQUENCE {
///   crlHash OtherHash,
///   crlIdentifier CrlIdentifier OPTIONAL }
/// </code>
/// </summary>
public partial class CrlValidatedID : Asn1Encodable {
	private OtherHash crlHash;

	private global::Org.BouncyCastle.Asn1.Esf.CrlIdentifier crlIdentifier;

	public static CrlValidatedID GetInstance(object obj) {
		if (obj is CrlValidatedID) {
			return (CrlValidatedID)obj;
		}
		else if (obj != null) {
			return new CrlValidatedID(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private CrlValidatedID(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.crlHash = OtherHash.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			this.crlIdentifier = global::Org.BouncyCastle.Asn1.Esf.CrlIdentifier.GetInstance(seq.GetObjectAt(1));
		}
	}

	public CrlValidatedID(OtherHash crlHash) : this(crlHash, null) {
	}

	public CrlValidatedID(OtherHash crlHash, global::Org.BouncyCastle.Asn1.Esf.CrlIdentifier crlIdentifier) {
		this.crlHash = crlHash;
		this.crlIdentifier = crlIdentifier;
	}

	public virtual OtherHash CrlHash {
		get {
			return this.crlHash;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Esf.CrlIdentifier CrlIdentifier {
		get {
			return this.crlIdentifier;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(this.crlHash.ToAsn1Object());
		if (null != this.crlIdentifier) {
			v.Add(this.crlIdentifier.ToAsn1Object());
		}
		return new DerSequence(v);
	}
}
