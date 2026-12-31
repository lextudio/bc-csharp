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

/// <summary><see href="https://tools.ietf.org/html/rfc3274">RFC 3274</see>: CMS Compressed Data.</summary>
/// <remarks>
/// <code>
/// CompressedData ::= SEQUENCE {
///     version CMSVersion,
///     compressionAlgorithm CompressionAlgorithmIdentifier,
///     encapContentInfo EncapsulatedContentInfo
/// }
/// </code>
/// </remarks>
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

	/// <summary>Return a CompressedData object from a tagged object.</summary>
	/// <param name="ato">the tagged object holding the object we want.</param>
	/// <param name="isExplicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static CompressedData GetInstance(Asn1TaggedObject ato, bool isExplicit) {
		return GetInstance(Asn1Sequence.GetInstance(ato, isExplicit));
	}

	/// <summary>Return a CompressedData object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="CompressedData"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with CompressedData structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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
