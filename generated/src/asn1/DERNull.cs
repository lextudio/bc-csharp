namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>An ASN.1 DER NULL object.</summary>
/// <remarks>Preferably use the constant:  DERNull.INSTANCE.</remarks>
public partial class DerNull : Asn1Null {
	public static readonly DerNull Instance = new DerNull();

	private static readonly byte[] zeroBytes = new byte[0];

	private DerNull() {
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, 0);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.NULL, zeroBytes);
	}
}
