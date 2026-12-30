namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

public partial class DerVideotexString : Asn1VideotexString {
	public DerVideotexString(byte[] octets) : this(octets, true) {
	}

	internal DerVideotexString(byte[] contents, bool clone) : base(contents, clone) {
	}
}
