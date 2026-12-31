namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>ASN.1 GENERAL-STRING data type.</summary>
/// <remarks>
/// This is an 8-bit encoded ISO 646 (ASCII) character set
/// with optional escapes to other character sets.
/// </remarks>
public partial class DerGeneralString : Asn1GeneralString {
	/// <summary>Construct a GeneralString from the passed in String.</summary>
	/// <param name="string">the string to be contained in this object.</param>
	public DerGeneralString(string @string) : base(@string) {
	}

	internal DerGeneralString(byte[] contents, bool clone) : base(contents, clone) {
	}
}
