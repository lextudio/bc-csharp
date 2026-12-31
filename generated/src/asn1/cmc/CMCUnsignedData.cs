namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///      id-aa-cmc-unsignedData OBJECT IDENTIFIER ::= {id-aa 34}
///
///      CMCUnsignedData ::= SEQUENCE {
///             bodyPartPath        BodyPartPath,
///             identifier          OBJECT IDENTIFIER,
///             content             ANY DEFINED BY identifier
///      }
/// </code>
/// </summary>
public partial class CmcUnsignedData : Asn1Encodable {
	private readonly BodyPartPath bodyPartPath;

	private readonly DerObjectIdentifier identifier;

	private readonly Asn1Encodable content;

	public CmcUnsignedData(BodyPartPath bodyPartPath, DerObjectIdentifier identifier, Asn1Encodable content) {
		this.bodyPartPath = bodyPartPath;
		this.identifier = identifier;
		this.content = content;
	}

	private CmcUnsignedData(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.bodyPartPath = BodyPartPath.GetInstance(seq.GetObjectAt(0));
		this.identifier = DerObjectIdentifier.GetInstance(seq.GetObjectAt(1));
		this.content = seq.GetObjectAt(2);
	}

	public static CmcUnsignedData GetInstance(object o) {
		if (o is CmcUnsignedData) {
			return (CmcUnsignedData)o;
		}
		if (o != null) {
			return new CmcUnsignedData(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(bodyPartPath);
		v.Add(identifier);
		v.Add(content);
		return new DerSequence(v);
	}

	public virtual BodyPartPath BodyPartPath {
		get {
			return bodyPartPath;
		}
	}

	public virtual DerObjectIdentifier Identifier {
		get {
			return identifier;
		}
	}

	public virtual Asn1Encodable Content {
		get {
			return content;
		}
	}
}
