namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * DER BMPString object encodes BMP (<i>Basic Multilingual Plane</i>) subset
 * (aka UCS-2) of UNICODE (ISO 10646) characters in codepoints 0 to 65535.
 * <p>
 * At ISO-10646:2011 the term "BMP" has been withdrawn, and replaced by
 * term "UCS-2".
 * </p>
 */
public partial class DerBmpString : Asn1bmpString {
	/*
	 * Basic constructor
	 * @param string a String to wrap as a BMP STRING.
	 */
	public DerBmpString(string @string) : base(@string) {
	}

	/*
	 * Basic constructor - byte encoded string.
	 * @param contents the encoded BMP STRING to wrap.
	 */
	internal DerBmpString(byte[] contents) : base(contents) {
	}

	internal DerBmpString(char[] @string) : base(@string) {
	}
}
