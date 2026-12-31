namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>DER UTF8String object.</summary>
public partial class DerUtf8String : Asn1utf8String {
	/// <summary>Basic constructor</summary>
	/// <param name="string">the string to be carried in the UTF8String object,</param>
	public DerUtf8String(string @string) : base(@string) {
	}

	internal DerUtf8String(byte[] contents, bool clone) : base(contents, clone) {
	}
}
