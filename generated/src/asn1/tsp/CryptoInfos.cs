namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>Implementation of the CryptoInfos element defined in RFC 4998:</summary>
/// <remarks>CryptoInfos ::= SEQUENCE SIZE (1..MAX) OF Attribute</remarks>
public partial class CryptoInfos : Asn1Encodable {
	private Asn1Sequence attributes;

	public static CryptoInfos GetInstance(object obj) {
		if (obj is CryptoInfos) {
			return (CryptoInfos)obj;
		}
		else if (obj != null) {
			return new CryptoInfos(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static CryptoInfos GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	private CryptoInfos(Asn1Sequence attributes) {
		this.attributes = attributes;
	}

	public CryptoInfos(Attribute[] attrs) {
		attributes = new DerSequence(attrs);
	}

	public virtual Attribute[] Attributes {
		get {
			Attribute[] rv = new Attribute[attributes.Count];
			for (int i = 0; i != rv.Length; i++) {
				rv[i] = Attribute.GetInstance(attributes.GetObjectAt(i));
			}
			return rv;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return attributes;
	}
}
