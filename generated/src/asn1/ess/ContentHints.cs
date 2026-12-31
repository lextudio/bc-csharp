namespace Org.BouncyCastle.Asn1.Ess;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;

public partial class ContentHints : Asn1Encodable {
	private Asn1utf8String contentDescription;

	private DerObjectIdentifier contentType;

	public static ContentHints GetInstance(object o) {
		if (o is ContentHints) {
			return (ContentHints)o;
		}
		else if (o != null) {
			return new ContentHints(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	/// <summary>constructor</summary>
	private ContentHints(Asn1Sequence seq) {
		Asn1Encodable @field = seq.GetObjectAt(0);
		int expected;
		if (@field.ToAsn1Object() is Asn1utf8String) {
			contentDescription = Asn1utf8String.GetInstance(@field);
			contentType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(1));
			expected = 2;
		}
		else {
			contentType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
			expected = 1;
		}
		if (seq.Count != expected) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
	}

	public ContentHints(DerObjectIdentifier contentType) {
		this.contentType = contentType;
		this.contentDescription = null;
	}

	public ContentHints(DerObjectIdentifier contentType, Asn1utf8String contentDescription) {
		this.contentType = contentType;
		this.contentDescription = contentDescription;
	}

	public virtual DerObjectIdentifier ContentType {
		get {
			return contentType;
		}
	}

	/// <remarks>Deprecated. Use <see cref="ContentHints.ContentDescriptionUTF8"/> instead.</remarks>
	public virtual DerUtf8String ContentDescription {
		get {
			return null == contentDescription || contentDescription is DerUtf8String ? (DerUtf8String)contentDescription : new DerUtf8String(contentDescription.String);
		}
	}

	public virtual Asn1utf8String ContentDescriptionUTF8 {
		get {
			return contentDescription;
		}
	}

	/// <summary>
	/// <code>
	/// ContentHints ::= SEQUENCE {
	///   contentDescription UTF8String (SIZE (1..MAX)) OPTIONAL,
	///   contentType ContentType }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (contentDescription != null) {
			v.Add(contentDescription);
		}
		v.Add(contentType);
		return new DerSequence(v);
	}
}
