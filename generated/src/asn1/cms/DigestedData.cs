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

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-7">RFC 5652</see> DigestedData object.
/// </summary>
/// <remarks>
/// <code>
/// DigestedData ::= SEQUENCE {
///       version CMSVersion,
///       digestAlgorithm DigestAlgorithmIdentifier,
///       encapContentInfo EncapsulatedContentInfo,
///       digest Digest }
/// </code>
/// </remarks>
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

	/// <summary>Return a DigestedData object from a tagged object.</summary>
	/// <param name="ato">the tagged object holding the object we want.</param>
	/// <param name="isExplicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static DigestedData GetInstance(Asn1TaggedObject ato, bool isExplicit) {
		return GetInstance(Asn1Sequence.GetInstance(ato, isExplicit));
	}

	/// <summary>Return a DigestedData object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="DigestedData"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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
