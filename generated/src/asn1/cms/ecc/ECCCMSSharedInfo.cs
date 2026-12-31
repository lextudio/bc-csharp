namespace Org.BouncyCastle.Asn1.Cms.Ecc;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <code>
///     ECC-CMS-SharedInfo ::= SEQUENCE {
///        keyInfo AlgorithmIdentifier,
///        entityUInfo [0] EXPLICIT OCTET STRING OPTIONAL,
///        suppPubInfo [2] EXPLICIT OCTET STRING   }
/// </code>
/// </summary>
public partial class ECC_CMS_SharedInfo : Asn1Encodable {
	private readonly AlgorithmIdentifier keyInfo;

	private readonly byte[] entityUInfo;

	private readonly byte[] suppPubInfo;

	public ECC_CMS_SharedInfo(AlgorithmIdentifier keyInfo, global::Org.BouncyCastle.Asn1.Asn1OctetString entityUInfo, global::Org.BouncyCastle.Asn1.Asn1OctetString suppPubInfo) {
		byte[] entityUInfo_ = Org.BouncyCastle.Sharpen.NetTypes.ToBytes(entityUInfo);
		byte[] suppPubInfo_ = Org.BouncyCastle.Sharpen.NetTypes.ToBytes(suppPubInfo);
		this.keyInfo = keyInfo;
		this.entityUInfo = Arrays.Clone(entityUInfo_);
		this.suppPubInfo = Arrays.Clone(suppPubInfo_);
	}

	public ECC_CMS_SharedInfo(AlgorithmIdentifier keyInfo, global::Org.BouncyCastle.Asn1.Asn1OctetString suppPubInfo) {
		byte[] suppPubInfo_ = Org.BouncyCastle.Sharpen.NetTypes.ToBytes(suppPubInfo);
		this.keyInfo = keyInfo;
		this.entityUInfo = null;
		this.suppPubInfo = Arrays.Clone(suppPubInfo_);
	}

	private ECC_CMS_SharedInfo(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.keyInfo = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		// entityUInfo [0] EXPLICIT OPTIONAL, then suppPubInfo [2] EXPLICIT
		int i = 1;
		byte[] entityUInfo = null;
		Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(i), 0);
		if (tag0 != null) {
			entityUInfo = Asn1OctetString.GetInstance(tag0, true).GetOctets();
			i++;
		}
		if (i >= seq.Count) {
			throw new System.ArgumentException("suppPubInfo missing");
		}
		this.entityUInfo = entityUInfo;
		this.suppPubInfo = Asn1OctetString.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(i++), IBerTags.ContextSpecific, 2), true).GetOctets();
		if (i != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + i);
		}
	}

	/// <summary>Return an ECC-CMS-SharedInfo object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///                 tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///                                  tagged object cannot be converted.
	/// </remarks>
	public static ECC_CMS_SharedInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static ECC_CMS_SharedInfo GetInstance(object obj) {
		if (obj is ECC_CMS_SharedInfo) {
			return (ECC_CMS_SharedInfo)obj;
		}
		else if (obj != null) {
			return new ECC_CMS_SharedInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(keyInfo);
		if (entityUInfo != null) {
			v.Add(new DerTaggedObject(true, 0, new DerOctetString(entityUInfo)));
		}
		v.Add(new DerTaggedObject(true, 2, new DerOctetString(suppPubInfo)));
		return new DerSequence(v);
	}
}
