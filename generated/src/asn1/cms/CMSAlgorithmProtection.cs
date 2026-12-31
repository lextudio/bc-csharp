namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/// <summary>From RFC 6211</summary>
/// <remarks>
/// <code>
/// CMSAlgorithmProtection ::= SEQUENCE {
///    digestAlgorithm         DigestAlgorithmIdentifier,
///    signatureAlgorithm  [1] SignatureAlgorithmIdentifier OPTIONAL,
///    macAlgorithm        [2] MessageAuthenticationCodeAlgorithm
///                                     OPTIONAL
/// }
/// (WITH COMPONENTS { signatureAlgorithm PRESENT,
///                    macAlgorithm ABSENT } |
///  WITH COMPONENTS { signatureAlgorithm ABSENT,
///                    macAlgorithm PRESENT })
/// </code>
/// </remarks>
public partial class CmsAlgorithmProtection : Asn1Encodable {
	public static readonly int Signature = 1;

	public static readonly int Mac = 2;

	private readonly AlgorithmIdentifier digestAlgorithm;

	private readonly AlgorithmIdentifier signatureAlgorithm;

	private readonly AlgorithmIdentifier macAlgorithm;

	public CmsAlgorithmProtection(AlgorithmIdentifier digestAlgorithm, int type, AlgorithmIdentifier algorithmIdentifier) {
		if (digestAlgorithm == null || algorithmIdentifier == null) {
			throw new System.ArgumentNullException(null, "AlgorithmIdentifiers cannot be null");
		}
		this.digestAlgorithm = digestAlgorithm;
		if (type == 1) {
			this.signatureAlgorithm = algorithmIdentifier;
			this.macAlgorithm = null;
		}
		else if (type == 2) {
			this.signatureAlgorithm = null;
			this.macAlgorithm = algorithmIdentifier;
		}
		else {
			throw new System.ArgumentException("Unknown type: " + type);
		}
	}

	private CmsAlgorithmProtection(Asn1Sequence sequence) {
		if (sequence.Count != 2) {
			throw new System.ArgumentException("Sequence wrong size: One of signatureAlgorithm or macAlgorithm must be present");
		}
		this.digestAlgorithm = AlgorithmIdentifier.GetInstance(sequence.GetObjectAt(0));
		Asn1TaggedObject tagged = Asn1TaggedObject.GetInstance(sequence.GetObjectAt(1));
		if (tagged.TagNo == 1) {
			this.signatureAlgorithm = AlgorithmIdentifier.GetInstance(tagged, false);
			this.macAlgorithm = null;
		}
		else if (tagged.TagNo == 2) {
			this.signatureAlgorithm = null;
			this.macAlgorithm = AlgorithmIdentifier.GetInstance(tagged, false);
		}
		else {
			throw new System.ArgumentException("Unknown tag found: " + tagged.TagNo);
		}
	}

	public static CmsAlgorithmProtection GetInstance(object obj) {
		if (obj is CmsAlgorithmProtection) {
			return (CmsAlgorithmProtection)obj;
		}
		else if (obj != null) {
			return new CmsAlgorithmProtection(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual AlgorithmIdentifier DigestAlgorithm {
		get {
			return digestAlgorithm;
		}
	}

	public virtual AlgorithmIdentifier MacAlgorithm {
		get {
			return macAlgorithm;
		}
	}

	public virtual AlgorithmIdentifier SignatureAlgorithm {
		get {
			return signatureAlgorithm;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(digestAlgorithm);
		if (signatureAlgorithm != null) {
			v.Add(new DerTaggedObject(false, 1, signatureAlgorithm));
		}
		if (macAlgorithm != null) {
			v.Add(new DerTaggedObject(false, 2, macAlgorithm));
		}
		return new DerSequence(v);
	}
}
