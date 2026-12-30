namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

/*
 * <a href="https://tools.ietf.org/html/rfc3274">RFC 3274</a>: CMS Compressed Data.
 *
 * <pre>
 * CompressedData ::= SEQUENCE {
 *     version CMSVersion,
 *     compressionAlgorithm CompressionAlgorithmIdentifier,
 *     encapContentInfo EncapsulatedContentInfo
 * }
 * </pre>
 */
public partial class CompressedData : Asn1Encodable {
	private DerInteger version;

	private AlgorithmIdentifier compressionAlgorithm;

	private ContentInfo encapContentInfo;

	public CompressedData(AlgorithmIdentifier compressionAlgorithm, ContentInfo encapContentInfo) {
		this.version = DerInteger.Zero;
		this.compressionAlgorithm = compressionAlgorithm;
		this.encapContentInfo = encapContentInfo;
	}

	private CompressedData(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("expected sequence size of 3");
		}
		this.version = (DerInteger)seq.GetObjectAt(0);
		this.compressionAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		this.encapContentInfo = ContentInfo.GetInstance(seq.GetObjectAt(2));
	}

	/*
	 * Return a CompressedData object from a tagged object.
	 *
	 * @param ato the tagged object holding the object we want.
	 * @param isExplicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *          tagged object cannot be converted.
	 */
	public static CompressedData GetInstance(Asn1TaggedObject ato, bool isExplicit) {
		return GetInstance(Asn1Sequence.GetInstance(ato, isExplicit));
	}

	/*
	 * Return a CompressedData object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link CompressedData} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with CompressedData structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static CompressedData GetInstance(object obj) {
		if (obj is CompressedData) {
			return (CompressedData)obj;
		}
		if (obj != null) {
			return new CompressedData(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual AlgorithmIdentifier CompressionAlgorithmIdentifier {
		get {
			return compressionAlgorithm;
		}
	}

	public virtual ContentInfo EncapContentInfo {
		get {
			return encapContentInfo;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(version);
		v.Add(compressionAlgorithm);
		v.Add(encapContentInfo);
		return new BerSequence(v);
	}
}
