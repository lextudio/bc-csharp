namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * ASN.1 GENERAL-STRING data type.
 * <p>
 * This is an 8-bit encoded ISO 646 (ASCII) character set
 * with optional escapes to other character sets.
 * </p>
 */
public partial class DerGeneralString : Asn1GeneralString {
	/*
	 * Construct a GeneralString from the passed in String.
	 *
	 * @param string the string to be contained in this object.
	 */
	public DerGeneralString(string @string) : base(@string) {
	}

	internal DerGeneralString(byte[] contents, bool clone) : base(contents, clone) {
	}
}
