namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>XMSSMTPublicKey</summary>
/// <remarks>
/// <code>
///     XMSSMTPublicKey ::= SEQUENCE {
///         version       INTEGER -- 0
///         publicSeed    OCTET STRING
///         root          OCTET STRING
///    }
/// </code>
/// </remarks>
public partial class XmssmtPublicKey : Asn1Encodable {
	private readonly byte[] publicSeed;

	private readonly byte[] root;

	public XmssmtPublicKey(byte[] publicSeed, byte[] root) {
		this.publicSeed = Arrays.Clone(publicSeed);
		this.root = Arrays.Clone(root);
	}

	private XmssmtPublicKey(Asn1Sequence seq) {
		if (!DerInteger.GetInstance(seq.GetObjectAt(0)).HasValue(0)) {
			throw new System.ArgumentException("unknown version of sequence");
		}
		this.publicSeed = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(1)).Octets);
		this.root = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(2)).Octets);
	}

	public static XmssmtPublicKey GetInstance(object o) {
		if (o is XmssmtPublicKey) {
			return (XmssmtPublicKey)o;
		}
		else if (o != null) {
			return new XmssmtPublicKey(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual byte[] PublicSeed {
		get {
			return Arrays.Clone(publicSeed);
		}
	}

	public virtual byte[] Root {
		get {
			return Arrays.Clone(root);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(DerInteger.Zero);
		// version
		v.Add(new DerOctetString(publicSeed));
		v.Add(new DerOctetString(root));
		return new DerSequence(v);
	}
}
