namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// DER BMPString object encodes BMP (Basic Multilingual Plane) subset
/// (aka UCS-2) of UNICODE (ISO 10646) characters in codepoints 0 to 65535.
/// </summary>
/// <remarks>
/// At ISO-10646:2011 the term "BMP" has been withdrawn, and replaced by
/// term "UCS-2".
/// </remarks>
public partial class DerBmpString : Asn1bmpString {
	/// <summary>Basic constructor</summary>
	/// <param name="string">a String to wrap as a BMP STRING.</param>
	public DerBmpString(string @string) : base(@string) {
	}

	/// <summary>Basic constructor - byte encoded string.</summary>
	/// <param name="contents">the encoded BMP STRING to wrap.</param>
	internal DerBmpString(byte[] contents) : base(contents) {
	}

	internal DerBmpString(char[] @string) : base(@string) {
	}
}
