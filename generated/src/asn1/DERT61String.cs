namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// DER T61String (also the teletex string), try not to use this if you don't need to. The standard support the encoding for
/// this has been withdrawn.
/// </summary>
public partial class DerT61String : Asn1t61String {
	/// <summary>Basic constructor - with string 8 bit assumed.</summary>
	/// <param name="string">the string to be wrapped.</param>
	public DerT61String(string @string) : base(@string) {
	}

	/// <summary>Basic constructor - string encoded as a sequence of bytes.</summary>
	/// <param name="string">the byte encoding of the string to be wrapped.</param>
	public DerT61String(byte[] @string) : this(@string, true) {
	}

	internal DerT61String(byte[] contents, bool clone) : base(contents, clone) {
	}
}
