namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Attributes = Org.BouncyCastle.Asn1.Cms.Attributes;
using ICmsObjectIdentifiers = Org.BouncyCastle.Asn1.Cms.ICmsObjectIdentifiers;
using ContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using SignedData = Org.BouncyCastle.Asn1.Cms.SignedData;

/// <summary>Implementation of the Archive Timestamp type defined in RFC4998.</summary>
/// <seealso href="https://tools.ietf.org/html/rfc4998"/>
public partial class ArchiveTimeStamp : Asn1Encodable {
	/// <summary>Return an ArchiveTimestamp from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <returns>an ArchiveTimestamp instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static ArchiveTimeStamp GetInstance(object obj) {
		if (obj is ArchiveTimeStamp) {
			return (ArchiveTimeStamp)obj;
		}
		else if (obj != null) {
			return new ArchiveTimeStamp(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static ArchiveTimeStamp GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new ArchiveTimeStamp(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
	}

	public static ArchiveTimeStamp GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new ArchiveTimeStamp(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
	}

	private readonly AlgorithmIdentifier digestAlgorithm;

	private readonly Attributes attributes;

	private readonly Asn1Sequence reducedHashTree;

	private readonly ContentInfo timeStamp;

	public ArchiveTimeStamp(AlgorithmIdentifier digestAlgorithm, PartialHashtree[] reducedHashTree, ContentInfo timeStamp) : this(digestAlgorithm, null, reducedHashTree, timeStamp) {
	}

	public ArchiveTimeStamp(ContentInfo timeStamp) : this(null, null, null, timeStamp) {
	}

	public ArchiveTimeStamp(AlgorithmIdentifier digestAlgorithm, Attributes attributes, PartialHashtree[] reducedHashTree, ContentInfo timeStamp) {
		if (timeStamp == null) {
			throw new System.ArgumentNullException(null, "'timeStamp' cannot be null");
		}
		this.digestAlgorithm = digestAlgorithm;
		this.attributes = attributes;
		this.reducedHashTree = DerSequence.FromElementsOptional(reducedHashTree);
		this.timeStamp = timeStamp;
	}

	private ArchiveTimeStamp(Asn1Sequence seq) {
		int count = seq.Count;
		int pos = 0;
		if (count < 1 || count > 4) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		// digestAlgorithm [Ø] AlgorithmIdentifier OPTIONAL
		AlgorithmIdentifier digestAlgorithm = null;
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				digestAlgorithm = AlgorithmIdentifier.GetTagged(tag0, false);
			}
		}
		this.digestAlgorithm = digestAlgorithm;
		// attributes [1] Attributes OPTIONAL
		Attributes attributes = null;
		if (pos < count) {
			Asn1TaggedObject tag1 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 1);
			if (tag1 != null) {
				pos++;
				attributes = Attributes.GetTagged(tag1, false);
			}
		}
		this.attributes = attributes;
		// reducedHashtree [2] SEQUENCE OF PartialHashtree OPTIONAL
		Asn1Sequence reducedHashTree = null;
		if (pos < count) {
			Asn1TaggedObject tag2 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 2);
			if (tag2 != null) {
				pos++;
				reducedHashTree = Asn1Sequence.GetInstance(tag2, false);
			}
		}
		this.reducedHashTree = reducedHashTree;
		// timeStamp ContentInfo
		timeStamp = ContentInfo.GetInstance(seq.GetObjectAt(pos++));
		if (pos != count) {
			throw new System.ArgumentException("Unexpected elements in sequence");
		}
	}

	public virtual AlgorithmIdentifier DigestAlgorithmIdentifier {
		get {
			if (digestAlgorithm != null) {
				return digestAlgorithm;
			}
			return GetTimeStampInfo().MessageImprint.HashAlgorithm;
		}
	}

	public virtual byte[] TimeStampDigestValue {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToBytes(GetTimeStampInfo().MessageImprint.HashedMessage);
		}
	}

	private TstInfo GetTimeStampInfo() {
		if (!ICmsObjectIdentifiers.SignedData.Equals(timeStamp.ContentType)) {
			throw new System.InvalidOperationException("cannot identify algorithm identifier for digest");
		}
		SignedData tsData = SignedData.GetInstance(timeStamp.Content);
		ContentInfo encapContentInfo = tsData.EncapContentInfo;
		if (!IPkcsObjectIdentifiers.IdCTTstInfo.Equals(encapContentInfo.ContentType)) {
			throw new System.InvalidOperationException("cannot parse time stamp");
		}
		Asn1OctetString encapContent = Asn1OctetString.GetInstance(encapContentInfo.Content);
		return TstInfo.GetInstance(encapContent.GetOctets());
	}

	/// <summary>Return the contents of the digestAlgorithm field - null if not set.</summary>
	/// <returns>the contents of the digestAlgorithm field, or null if not set.</returns>
	public virtual AlgorithmIdentifier GetDigestAlgorithm() {
		return digestAlgorithm;
	}

	/// <summary>Return the first node in the reduced hash tree which contains the leaf node.</summary>
	/// <value>the node containing the data hashes, null if no reduced hash tree is present.</value>
	public virtual PartialHashtree HashTreeLeaf {
		get {
			if (reducedHashTree == null) {
				return null;
			}
			return PartialHashtree.GetInstance(reducedHashTree.GetObjectAt(0));
		}
	}

	public virtual PartialHashtree[] ReducedHashTree {
		get {
			if (reducedHashTree == null) {
				return null;
			}
			PartialHashtree[] rv = new PartialHashtree[reducedHashTree.Count];
			for (int i = 0; i != rv.Length; i++) {
				rv[i] = PartialHashtree.GetInstance(reducedHashTree.GetObjectAt(i));
			}
			return rv;
		}
	}

	public virtual ContentInfo TimeStamp {
		get {
			return timeStamp;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		if (digestAlgorithm != null) {
			v.Add(new DerTaggedObject(false, 0, digestAlgorithm));
		}
		if (attributes != null) {
			v.Add(new DerTaggedObject(false, 1, attributes));
		}
		if (reducedHashTree != null) {
			v.Add(new DerTaggedObject(false, 2, reducedHashTree));
		}
		v.Add(timeStamp);
		return new DerSequence(v);
	}
}
