namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

public partial class DerGraphicString : Asn1GraphicString {
	public DerGraphicString(byte[] octets) : this(octets, true) {
	}

	internal DerGraphicString(byte[] contents, bool clone) : base(contents, clone) {
	}
}
