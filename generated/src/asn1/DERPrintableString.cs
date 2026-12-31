namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>DER PrintableString object.</summary>
/// <remarks>
/// <para>
/// X.680 section 37.4 defines PrintableString character codes as ASCII subset of following characters:
/// </para>
/// <list type="bullet">
/// <item><description>Latin capital letters: 'A' .. 'Z'</description></item>
/// <item><description>Latin small letters: 'a' .. 'z'</description></item>
/// <item><description>Digits: '0'..'9'</description></item>
/// <item><description>Space</description></item>
/// <item><description>Apostrophe: '\''</description></item>
/// <item><description>Left parenthesis: '('</description></item>
/// <item><description>Right parenthesis: ')'</description></item>
/// <item><description>Plus sign: '+'</description></item>
/// <item><description>Comma: ','</description></item>
/// <item><description>Hyphen-minus: '-'</description></item>
/// <item><description>Full stop: '.'</description></item>
/// <item><description>Solidus: '/'</description></item>
/// <item><description>Colon: ':'</description></item>
/// <item><description>Equals sign: '='</description></item>
/// <item><description>Question mark: '?'</description></item>
/// </list>
/// <para>
/// Explicit character set escape sequences are not allowed.
/// </para>
/// </remarks>
public partial class DerPrintableString : Asn1PrintableString {
	/// <summary>Basic constructor - this does not validate the string</summary>
	public DerPrintableString(string @string) : this(@string, false) {
	}

	/// <summary>Constructor with optional validation.</summary>
	/// <param name="string">the base string to wrap.</param>
	/// <param name="validate">whether or not to check the string.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if validate is true and the string
	/// contains characters that should not be in a PrintableString.
	/// </remarks>
	public DerPrintableString(string @string, bool validate) : base(@string, validate) {
	}

	internal DerPrintableString(byte[] contents, bool clone) : base(contents, clone) {
	}
}
