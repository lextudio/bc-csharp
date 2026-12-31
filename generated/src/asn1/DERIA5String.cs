namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>DER IA5String object - this is a ISO 646 (ASCII) string encoding code points 0 to 127.</summary>
/// <remarks>Explicit character set escape sequences are not allowed.</remarks>
public partial class DerIA5String : Asn1ia5String {
	/// <summary>Basic constructor - without validation.</summary>
	/// <param name="string">the base string to use..</param>
	public DerIA5String(string @string) : this(@string, false) {
	}

	/// <summary>Constructor with optional validation.</summary>
	/// <param name="string">the base string to wrap.</param>
	/// <param name="validate">whether or not to check the string.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if validate is true and the string
	/// contains characters that should not be in an IA5String.
	/// </remarks>
	public DerIA5String(string @string, bool validate) : base(@string, validate) {
	}

	internal DerIA5String(byte[] contents, bool clone) : base(contents, clone) {
	}
}
