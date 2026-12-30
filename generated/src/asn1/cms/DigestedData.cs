namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-7">RFC 5652</a> DigestedData object.
 * <pre>
 * DigestedData ::= SEQUENCE {
 *       version CMSVersion,
 *       digestAlgorithm DigestAlgorithmIdentifier,
 *       encapContentInfo EncapsulatedContentInfo,
 *       digest Digest }
 * </pre>
 */
public partial class DigestedData : Asn1Encodable {
	private DerInteger version;

	private AlgorithmIdentifier digestAlgorithm;

	private ContentInfo encapContentInfo;

	private Asn1OctetString digest;

	public DigestedData(AlgorithmIdentifier digestAlgorithm, ContentInfo encapContentInfo, global::Org.BouncyCastle.Asn1.Asn1OctetString digest) {
		byte[] digest_ = Org.BouncyCastle.Sharpen.NetTypes.ToBytes(digest);
		this.version = DerInteger.Zero;
		this.digestAlgorithm = digestAlgorithm;
		this.encapContentInfo = encapContentInfo;
		this.digest = new DerOctetString(Arrays.Clone(digest_));
	}

	private DigestedData(Asn1Sequence seq) {
		if (seq.Count != 4) {
			throw new System.ArgumentException("expected sequence size of 4");
		}
		this.version = (DerInteger)seq.GetObjectAt(0);
		this.digestAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		this.encapContentInfo = ContentInfo.GetInstance(seq.GetObjectAt(2));
		this.digest = Asn1OctetString.GetInstance(seq.GetObjectAt(3));
	}

	/*
	 * Return a DigestedData object from a tagged object.
	 *
	 * @param ato the tagged object holding the object we want.
	 * @param isExplicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *          tagged object cannot be converted.
	 */
	public static DigestedData GetInstance(Asn1TaggedObject ato, bool isExplicit) {
		return GetInstance(Asn1Sequence.GetInstance(ato, isExplicit));
	}

	/*
	 * Return a DigestedData object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link DigestedData} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static DigestedData GetInstance(object obj) {
		if (obj is DigestedData) {
			return (DigestedData)obj;
		}
		if (obj != null) {
			return new DigestedData(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual AlgorithmIdentifier DigestAlgorithm {
		get {
			return digestAlgorithm;
		}
	}

	public virtual ContentInfo EncapContentInfo {
		get {
			return encapContentInfo;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(version);
		v.Add(digestAlgorithm);
		v.Add(encapContentInfo);
		v.Add(digest);
		return new BerSequence(v);
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString Digest {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(Arrays.Clone(digest.GetOctets()));
		}
	}
}
