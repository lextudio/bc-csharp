namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * DER VisibleString object encoding ISO 646 (ASCII) character code points 32 to 126.
 * <p>
 * Explicit character set escape sequences are not allowed.
 * </p>
 */
public partial class DerVisibleString : Asn1VisibleString {
	/*
	 * Basic constructor
	 *
	 * @param string the string to be carried in the VisibleString object,
	 */
	public DerVisibleString(string @string) : base(@string) {
	}

	internal DerVisibleString(byte[] contents, bool clone) : base(contents, clone) {
	}
}
