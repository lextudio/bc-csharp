namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1VisibleString = Org.BouncyCastle.Asn1.Asn1VisibleString;
using Asn1bmpString = Org.BouncyCastle.Asn1.Asn1bmpString;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using DerBmpString = Org.BouncyCastle.Asn1.DerBmpString;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;
using DerVisibleString = Org.BouncyCastle.Asn1.DerVisibleString;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;
using IAsn1String = Org.BouncyCastle.Asn1.IAsn1String;

/// <summary>
/// <c>DisplayText</c> class, used in
/// <c>CertificatePolicies</c> X509 V3 extensions (in policy qualifiers).
/// </summary>
/// <seealso cref="PolicyQualifierInfo"/>
/// <seealso cref="PolicyInformation"/>
/// <remarks>
/// It stores a string in a chosen encoding.
/// <code>
/// DisplayText ::= CHOICE {
///      ia5String        IA5String      (SIZE (1..200)),
///      visibleString    VisibleString  (SIZE (1..200)),
///      bmpString        BMPString      (SIZE (1..200)),
///      utf8String       UTF8String     (SIZE (1..200)) }
/// </code>
/// </remarks>
public partial class DisplayText : Asn1Encodable, IAsn1Choice {
	/// <summary>Constant corresponding to ia5String encoding.</summary>
	public const int ContentTypeIA5String = 0;

	/// <summary>Constant corresponding to bmpString encoding.</summary>
	public const int ContentTypeBmpString = 1;

	/// <summary>Constant corresponding to utf8String encoding.</summary>
	public const int ContentTypeUtf8String = 2;

	/// <summary>Constant corresponding to visibleString encoding.</summary>
	public const int ContentTypeVisibleString = 3;

	/// <summary>Describe constant <c>DISPLAY_TEXT_MAXIMUM_SIZE</c> here.</summary>
	public const int DisplayTextMaximumSize = 200;

	internal int contentType;

	internal IAsn1String contents;

	/// <summary>Creates a new <c>DisplayText</c> instance.</summary>
	/// <param name="type">the desired encoding type for the text.</param>
	/// <param name="text">
	/// the text to store. Strings longer than 200
	/// characters are truncated.
	/// </param>
	public DisplayText(int type, string text) {
		if (text.Length > DisplayTextMaximumSize) {
			// RFC3280 limits these strings to 200 chars
			// truncate the string
			text = text.SubstringTo(0, DisplayTextMaximumSize);
		}
		contentType = type;
		switch (type) {
		case ContentTypeIA5String:
			contents = new DerIA5String(text);
			break;
		case ContentTypeUtf8String:
			contents = new DerUtf8String(text);
			break;
		case ContentTypeVisibleString:
			contents = new DerVisibleString(text);
			break;
		case ContentTypeBmpString:
			contents = new DerBmpString(text);
			break;
		default:
			contents = new DerUtf8String(text);
			break;
		}
	}

	/// <summary>Creates a new <c>DisplayText</c> instance.</summary>
	/// <param name="text">
	/// the text to encapsulate. Strings longer than 200
	/// characters are truncated.
	/// </param>
	public DisplayText(string text) {
		// by default use UTF8String
		if (text.Length > DisplayTextMaximumSize) {
			text = text.SubstringTo(0, DisplayTextMaximumSize);
		}
		contentType = ContentTypeUtf8String;
		contents = new DerUtf8String(text);
	}

	/// <summary>Creates a new <c>DisplayText</c> instance.</summary>
	/// <param name="de">an <c>ASN1String</c> instance.</param>
	/// <remarks>
	/// Useful when reading back a <c>DisplayText</c> class
	/// from it's ASN1String form.
	/// </remarks>
	private DisplayText(IAsn1String de) {
		contents = de;
		if (de is Asn1utf8String) {
			contentType = ContentTypeUtf8String;
		}
		else if (de is Asn1bmpString) {
			contentType = ContentTypeBmpString;
		}
		else if (de is Asn1ia5String) {
			contentType = ContentTypeIA5String;
		}
		else if (de is Asn1VisibleString) {
			contentType = ContentTypeVisibleString;
		}
		else {
			throw new System.ArgumentException("unknown STRING type in DisplayText");
		}
	}

	public static DisplayText GetInstance(object obj) {
		if (obj is IAsn1String) {
			return new DisplayText((IAsn1String)obj);
		}
		else if (obj == null || obj is DisplayText) {
			return (DisplayText)obj;
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	public static DisplayText GetInstance(Asn1TaggedObject obj, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("choice item must be explicitly tagged");
		}
		return GetInstance(obj.ExplicitBaseObject);
	}

	public override Asn1Object ToAsn1Object() {
		return (Asn1Object)contents;
	}

	/// <summary>Returns the stored <c>String</c> object.</summary>
	/// <value>the stored text as a <c>String</c>.</value>
	public virtual string String {
		get {
			return contents.String;
		}
	}
}
