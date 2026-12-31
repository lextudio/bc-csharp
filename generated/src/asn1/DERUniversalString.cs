namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// DER UniversalString object - encodes UNICODE (ISO 10646) characters using 32-bit format. In Java we
/// have no way of representing this directly so we rely on byte arrays to carry these.
/// </summary>
public partial class DerUniversalString : Asn1UniversalString {
	/// <summary>Basic constructor - byte encoded string.</summary>
	/// <param name="string">the byte encoding of the string to be carried in the UniversalString object,</param>
	public DerUniversalString(byte[] @string) : this(@string, true) {
	}

	internal DerUniversalString(byte[] contents, bool clone) : base(contents, clone) {
	}
}
