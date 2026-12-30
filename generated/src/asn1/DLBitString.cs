namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * A Definite length BIT STRING
 */
public partial class DLBitString : DerBitString {
	public DLBitString(byte[] data) : this(data, 0) {
	}

	public DLBitString(byte data, int padBits) : base(data, padBits) {
	}

	public DLBitString(byte[] data, int padBits) : base(data, padBits) {
	}

	public DLBitString(int namedBits) : base(namedBits) {
	}

	public DLBitString(Asn1Encodable obj) : base(DerBitString.DerEncodedContents(obj), false) {
	}

	internal DLBitString(byte[] contents, bool check) : base(contents, check) {
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, contents.Length);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.BIT_STRING, contents);
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}

	internal static int EncodedLength(bool withTag, int contentsLength) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, contentsLength);
	}

	internal static void Encode(Asn1OutputStream @out, bool withTag, byte[] buf, int off, int len) {
		@out.WriteEncodingDL(withTag, IBerTags.BIT_STRING, buf, off, len);
	}

	internal static void Encode(Asn1OutputStream @out, bool withTag, byte pad, byte[] buf, int off, int len) {
		@out.WriteEncodingDL(withTag, IBerTags.BIT_STRING, pad, buf, off, len);
	}

	internal override Asn1Object ToDERObject() {
		return new DerBitString(contents, false);
	}
}
