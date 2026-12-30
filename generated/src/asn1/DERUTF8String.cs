namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * DER UTF8String object.
 */
public partial class DerUtf8String : Asn1utf8String {
	/*
	 * Basic constructor
	 *
	 * @param string the string to be carried in the UTF8String object,
	 */
	public DerUtf8String(string @string) : base(@string) {
	}

	internal DerUtf8String(byte[] contents, bool clone) : base(contents, clone) {
	}
}
