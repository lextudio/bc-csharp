namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/// <summary>
/// <code>
///  CMSORIforKEMOtherInfo ::= SEQUENCE {
///     wrap KeyEncryptionAlgorithmIdentifier,
///     kekLength INTEGER (1..65535),
///     ukm [0] EXPLICIT UserKeyingMaterial OPTIONAL
///   }
///
///   UserKeyingMaterial ::= OCTET STRING
/// </code>
/// </summary>
public partial class CmsorIforKemOtherInfo : Asn1Encodable {
	private readonly AlgorithmIdentifier wrap;

	private readonly int kekLength;

	private readonly byte[] ukm;

	public CmsorIforKemOtherInfo(AlgorithmIdentifier wrap, int kekLength) : this(wrap, kekLength, null) {
	}

	public CmsorIforKemOtherInfo(AlgorithmIdentifier wrap, int kekLength, byte[] ukm) {
		if (kekLength > 65535) {
			throw new System.ArgumentException("kekLength must be <= 65535");
		}
		if (kekLength < 1) {
			throw new System.ArgumentException("kekLength must be >= 1");
		}
		this.wrap = wrap;
		this.kekLength = kekLength;
		this.ukm = ukm;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(wrap);
		v.Add(DerInteger.ValueOf(kekLength));
		if (ukm != null) {
			v.Add(new DerTaggedObject(true, 0, new DerOctetString(ukm)));
		}
		return new DerSequence(v);
	}
}
