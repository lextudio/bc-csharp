namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>DER VisibleString object encoding ISO 646 (ASCII) character code points 32 to 126.</summary>
/// <remarks>Explicit character set escape sequences are not allowed.</remarks>
public partial class DerVisibleString : Asn1VisibleString {
	/// <summary>Basic constructor</summary>
	/// <param name="string">the string to be carried in the VisibleString object,</param>
	public DerVisibleString(string @string) : base(@string) {
	}

	internal DerVisibleString(byte[] contents, bool clone) : base(contents, clone) {
	}
}
