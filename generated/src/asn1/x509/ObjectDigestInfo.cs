namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerEnumerated = Org.BouncyCastle.Asn1.DerEnumerated;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>ObjectDigestInfo ASN.1 structure used in v2 attribute certificates.</summary>
/// <remarks>
/// <code>
///    ObjectDigestInfo ::= SEQUENCE {
///         digestedObjectType  ENUMERATED {
///                 publicKey            (0),
///                 publicKeyCert        (1),
///                 otherObjectTypes     (2) },
///                         -- otherObjectTypes MUST NOT
///                         -- be used in this profile
///         otherObjectTypeID   OBJECT IDENTIFIER OPTIONAL,
///         digestAlgorithm     AlgorithmIdentifier,
///         objectDigest        BIT STRING
///    }
/// </code>
/// </remarks>
public partial class ObjectDigestInfo : Asn1Encodable {
	/// <summary>The public key is hashed.</summary>
	public const int PublicKey = 0;

	/// <summary>The public key certificate is hashed.</summary>
	public const int PublicKeyCert = 1;

	/// <summary>An other object is hashed.</summary>
	public const int OtherObjectDigest = 2;

	internal DerEnumerated digestedObjectType;

	internal DerObjectIdentifier otherObjectTypeID;

	internal AlgorithmIdentifier digestAlgorithm;

	internal DerBitString objectDigest;

	public static ObjectDigestInfo GetInstance(object obj) {
		if (obj is ObjectDigestInfo) {
			return (ObjectDigestInfo)obj;
		}
		if (obj != null) {
			return new ObjectDigestInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static ObjectDigestInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Constructor from given details.</summary>
	/// <param name="digestedObjectType">The digest object type.</param>
	/// <param name="otherObjectTypeID">
	/// The object type ID for
	///            <c>otherObjectDigest</c>.
	/// </param>
	/// <param name="digestAlgorithm">The algorithm identifier for the hash.</param>
	/// <param name="objectDigest">The hash value.</param>
	/// <remarks>
	/// If <c>digestedObjectType</c> is not <see cref="ObjectDigestInfo.PublicKeyCert"/> or
	/// <see cref="ObjectDigestInfo.PublicKey"/> <c>otherObjectTypeID</c> must be given,
	/// otherwise it is ignored.
	/// </remarks>
	public ObjectDigestInfo(int digestedObjectType, DerObjectIdentifier otherObjectTypeID, AlgorithmIdentifier digestAlgorithm, byte[] objectDigest) {
		this.digestedObjectType = DerEnumerated.ValueOf(digestedObjectType);
		if (digestedObjectType == OtherObjectDigest) {
			this.otherObjectTypeID = otherObjectTypeID;
		}
		this.digestAlgorithm = digestAlgorithm;
		this.objectDigest = new DerBitString(objectDigest);
	}

	private ObjectDigestInfo(Asn1Sequence seq) {
		if (seq.Count > 4 || seq.Count < 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		digestedObjectType = DerEnumerated.GetInstance(seq.GetObjectAt(0));
		int offset = 0;
		if (seq.Count == 4) {
			otherObjectTypeID = DerObjectIdentifier.GetInstance(seq.GetObjectAt(1));
			offset++;
		}
		digestAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1 + offset));
		objectDigest = DerBitString.GetInstance(seq.GetObjectAt(2 + offset));
	}

	public virtual DerEnumerated DigestedObjectType {
		get {
			return digestedObjectType;
		}
	}

	public virtual DerObjectIdentifier OtherObjectTypeID {
		get {
			return otherObjectTypeID;
		}
	}

	public virtual AlgorithmIdentifier DigestAlgorithm {
		get {
			return digestAlgorithm;
		}
	}

	public virtual DerBitString ObjectDigest {
		get {
			return objectDigest;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///    ObjectDigestInfo ::= SEQUENCE {
	///         digestedObjectType  ENUMERATED {
	///                 publicKey            (0),
	///                 publicKeyCert        (1),
	///                 otherObjectTypes     (2) },
	///                         -- otherObjectTypes MUST NOT
	///                         -- be used in this profile
	///         otherObjectTypeID   OBJECT IDENTIFIER OPTIONAL,
	///         digestAlgorithm     AlgorithmIdentifier,
	///         objectDigest        BIT STRING
	///    }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(digestedObjectType);
		if (otherObjectTypeID != null) {
			v.Add(otherObjectTypeID);
		}
		v.Add(digestAlgorithm);
		v.Add(objectDigest);
		return new DerSequence(v);
	}
}
