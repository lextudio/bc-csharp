namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * DER UniversalString object - encodes UNICODE (ISO 10646) characters using 32-bit format. In Java we
 * have no way of representing this directly so we rely on byte arrays to carry these.
 */
public partial class DerUniversalString : Asn1UniversalString {
	/*
	 * Basic constructor - byte encoded string.
	 *
	 * @param string the byte encoding of the string to be carried in the UniversalString object,
	 */
	public DerUniversalString(byte[] @string) : this(@string, true) {
	}

	internal DerUniversalString(byte[] contents, bool clone) : base(contents, clone) {
	}
}
