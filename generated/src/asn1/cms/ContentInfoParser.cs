namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using IAsn1SequenceParser = Org.BouncyCastle.Asn1.IAsn1SequenceParser;
using IAsn1TaggedObjectParser = Org.BouncyCastle.Asn1.IAsn1TaggedObjectParser;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-3">RFC 5652</see> <see cref="ContentInfo"/> object parser.
/// </summary>
/// <remarks>
/// <code>
/// ContentInfo ::= SEQUENCE {
///     contentType ContentType,
///     content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
/// </code>
/// </remarks>
public partial class ContentInfoParser {
	private DerObjectIdentifier contentType;

	private IAsn1TaggedObjectParser content;

	public ContentInfoParser(IAsn1SequenceParser seq) {
		contentType = (DerObjectIdentifier)seq.ReadObject();
		if (contentType == null) {
			throw new System.IO.IOException("ContentInfo missing contentType");
		}
		IAsn1Convertible next = seq.ReadObject();
		if (next != null && !(next is IAsn1TaggedObjectParser)) {
			throw new System.IO.IOException("ContentInfo has an unexpected element where content [0] is expected");
		}
		content = (IAsn1TaggedObjectParser)next;
	}

	public virtual DerObjectIdentifier ContentType {
		get {
			return contentType;
		}
	}

	public virtual IAsn1Convertible GetContent(int tag) {
		if (content != null) {
			// TODO[cms] Ideally we could enforce the claimed tag
			//            return ASN1Util.parseContextBaseUniversal(content, 0, true, tag);
			return Asn1Utilities.ParseExplicitContextBaseObject(content, 0);
		}
		return null;
	}
}
