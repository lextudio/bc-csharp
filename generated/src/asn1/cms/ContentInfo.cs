namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using BerTaggedObject = Org.BouncyCastle.Asn1.BerTaggedObject;
using DLSequence = Org.BouncyCastle.Asn1.DLSequence;
using DLTaggedObject = Org.BouncyCastle.Asn1.DLTaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-3">RFC 5652</see> ContentInfo, and
/// <see href="https://tools.ietf.org/html/rfc5652#section-5.2">RFC 5652</see> EncapsulatedContentInfo objects.
/// </summary>
/// <remarks>
/// <code>
/// ContentInfo ::= SEQUENCE {
///     contentType ContentType,
///     content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL
/// }
///
/// EncapsulatedContentInfo ::= SEQUENCE {
///     eContentType ContentType,
///     eContent [0] EXPLICIT OCTET STRING OPTIONAL
/// }
/// </code>
/// </remarks>
public partial class ContentInfo : Asn1Encodable, ICmsObjectIdentifiers {
	private readonly DerObjectIdentifier contentType;

	private readonly Asn1Encodable content;

	private readonly bool isDefiniteLength;

	/// <summary>Return an ContentInfo object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="ContentInfo"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with ContentInfo structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static ContentInfo GetInstance(object obj) {
		if (obj is ContentInfo) {
			return (ContentInfo)obj;
		}
		else if (obj != null) {
			return new ContentInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static ContentInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new ContentInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
	}

	public static ContentInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new ContentInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
	}

	private ContentInfo(Asn1Sequence seq) {
		int count = seq.Count;
		if (count < 1 || count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		this.contentType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		Asn1Encodable content = null;
		if (count > 1) {
			Asn1TaggedObject tagged = Asn1TaggedObject.GetContextInstance(seq.GetObjectAt(1));
			if (!tagged.IsExplicit || tagged.TagNo != 0) {
				throw new System.ArgumentException("Bad tag for 'content'");
			}
			content = tagged.ExplicitBaseObject;
		}
		this.content = content;
		isDefiniteLength = !(seq is BerSequence);
	}

	public ContentInfo(DerObjectIdentifier contentType, Asn1Encodable content) {
		if (contentType == null) {
			throw new System.ArgumentNullException(null, "'contentType' cannot be null");
		}
		this.contentType = contentType;
		this.content = content;
		if (content != null) {
			Asn1Object prim = content.ToAsn1Object();
			this.isDefiniteLength = (prim is DerOctetString || prim is DerSequence) && !(prim is BerOctetString || prim is BerSequence);
		}
		else {
			// no content, keep it simple.
			this.isDefiniteLength = true;
		}
	}

	public virtual DerObjectIdentifier ContentType {
		get {
			return contentType;
		}
	}

	public virtual Asn1Encodable Content {
		get {
			return content;
		}
	}

	/// <summary>Return true if this object encapsulates a definite-length structure.</summary>
	/// <value>true if definite-length, false if indefinite.</value>
	public virtual bool IsDefiniteLength {
		get {
			return isDefiniteLength;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		if (isDefiniteLength) {
			return content == null ? new DLSequence(contentType) : new DLSequence(contentType, new DLTaggedObject(0, content));
		}
		return content == null ? new BerSequence(contentType) : new BerSequence(contentType, new BerTaggedObject(0, content));
	}
}
