namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// DER NumericString object - this is an ascii string of characters {0,1,2,3,4,5,6,7,8,9, }.
/// ASN.1 NUMERIC-STRING object.
/// </summary>
/// <remarks>
/// <para>
/// This is an ASCII string of characters {0,1,2,3,4,5,6,7,8,9} + space.
/// </para><para>
/// See X.680 section 37.2.
/// </para><para>
/// Explicit character set escape sequences are not allowed.</para>
/// </remarks>
public partial class DerNumericString : Asn1NumericString {
	/// <summary>Basic constructor -  without validation..</summary>
	public DerNumericString(string @string) : this(@string, false) {
	}

	/// <summary>Constructor with optional validation.</summary>
	/// <param name="string">the base string to wrap.</param>
	/// <param name="validate">whether or not to check the string.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if validate is true and the string
	/// contains characters that should not be in a NumericString.
	/// </remarks>
	public DerNumericString(string @string, bool validate) : base(@string, validate) {
	}

	internal DerNumericString(byte[] contents, bool clone) : base(contents, clone) {
	}
}
