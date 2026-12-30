namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1SequenceParser = Org.BouncyCastle.Asn1.Asn1SequenceParser;
using Asn1TaggedObjectParser = Org.BouncyCastle.Asn1.Asn1TaggedObjectParser;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-3">RFC 5652</a> {@link ContentInfo} object parser.
 *
 * <pre>
 * ContentInfo ::= SEQUENCE {
 *     contentType ContentType,
 *     content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
 * </pre>
 */
public partial class ContentInfoParser {
	private DerObjectIdentifier contentType;

	private Asn1TaggedObjectParser content;

	public ContentInfoParser(Asn1SequenceParser seq) {
		contentType = (DerObjectIdentifier)seq.ReadObject();
		if (contentType == null) {
			throw new System.IO.IOException("ContentInfo missing contentType");
		}
		IAsn1Convertible next = seq.ReadObject();
		if (next != null && !(next is Asn1TaggedObjectParser)) {
			throw new System.IO.IOException("ContentInfo has an unexpected element where content [0] is expected");
		}
		content = (Asn1TaggedObjectParser)next;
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
