namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * DER IA5String object - this is a ISO 646 (ASCII) string encoding code points 0 to 127.
 * <p>
 * Explicit character set escape sequences are not allowed.
 * </p>
 */
public partial class DerIA5String : Asn1ia5String {
	/*
	 * Basic constructor - without validation.
	 * @param string the base string to use..
	 */
	public DerIA5String(string @string) : this(@string, false) {
	}

	/*
	 * Constructor with optional validation.
	 *
	 * @param string the base string to wrap.
	 * @param validate whether or not to check the string.
	 * @throws IllegalArgumentException if validate is true and the string
	 * contains characters that should not be in an IA5String.
	 */
	public DerIA5String(string @string, bool validate) : base(@string, validate) {
	}

	internal DerIA5String(byte[] contents, bool clone) : base(contents, clone) {
	}
}
