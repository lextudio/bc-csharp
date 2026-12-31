namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BerOctetString = Org.BouncyCastle.Asn1.BerOctetString;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using BerTaggedObject = Org.BouncyCastle.Asn1.BerTaggedObject;
using DLSequence = Org.BouncyCastle.Asn1.DLSequence;
using DLTaggedObject = Org.BouncyCastle.Asn1.DLTaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.1">RFC 5652</see> EncryptedContentInfo object.
/// </summary>
/// <remarks>
/// <code>
/// EncryptedContentInfo ::= SEQUENCE {
///     contentType ContentType,
///     contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
///     encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL
/// }
/// </code>
/// </remarks>
public partial class EncryptedContentInfo : Asn1Encodable {
	private DerObjectIdentifier contentType;

	private AlgorithmIdentifier contentEncryptionAlgorithm;

	private Asn1OctetString encryptedContent;

	public EncryptedContentInfo(DerObjectIdentifier contentType, AlgorithmIdentifier contentEncryptionAlgorithm, Asn1OctetString encryptedContent) {
		this.contentType = contentType;
		this.contentEncryptionAlgorithm = contentEncryptionAlgorithm;
		this.encryptedContent = encryptedContent;
	}

	private EncryptedContentInfo(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		contentType = (DerObjectIdentifier)seq.GetObjectAt(0);
		contentEncryptionAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
		if (seq.Count > 2) {
			encryptedContent = Asn1OctetString.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(2), IBerTags.ContextSpecific, 0), false);
		}
	}

	/// <summary>Return an EncryptedContentInfo object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="EncryptedContentInfo"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static EncryptedContentInfo GetInstance(object obj) {
		if (obj is EncryptedContentInfo) {
			return (EncryptedContentInfo)obj;
		}
		if (obj != null) {
			return new EncryptedContentInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerObjectIdentifier ContentType {
		get {
			return contentType;
		}
	}

	public virtual AlgorithmIdentifier ContentEncryptionAlgorithm {
		get {
			return contentEncryptionAlgorithm;
		}
	}

	public virtual Asn1OctetString EncryptedContent {
		get {
			return encryptedContent;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// The encoding follows the encrypted content: a <see cref="BerOctetString"/>
	/// keeps the indefinite-length (BER) form this class has always produced,
	/// any definite-length octet string (e.g. a parse of a DER-encoded
	/// message, or a DEROctetString supplied by a generator honouring a
	/// definite-length encoding request) yields a definite-length sequence.
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(contentType);
		v.Add(contentEncryptionAlgorithm);
		if (encryptedContent != null) {
			if (encryptedContent is BerOctetString) {
				v.Add(new BerTaggedObject(false, 0, encryptedContent));
			}
			else {
				v.Add(new DLTaggedObject(false, 0, encryptedContent));
				return new DLSequence(v);
			}
		}
		return new BerSequence(v);
	}
}
