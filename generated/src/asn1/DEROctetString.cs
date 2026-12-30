namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Carrier class for a DER encoding OCTET STRING
 */
public partial class DerOctetString : Asn1OctetString {
	public static readonly DerOctetString Empty = new DerOctetString(Asn1OctetString.EMPTY_OCTETS);

	public static DerOctetString FromContents(byte[] contents) {
		if (contents == null) {
			throw new System.ArgumentNullException(null, "'contents' cannot be null");
		}
		return InternalFromContents(contents);
	}

	public static DerOctetString FromContentsOptional(byte[] contents) {
		return contents == null ? null : InternalFromContents(contents);
	}

	public static DerOctetString WithContents(byte[] contents) {
		if (contents == null) {
			throw new System.ArgumentNullException(null, "'contents' cannot be null");
		}
		return InternalWithContents(contents);
	}

	public static DerOctetString WithContentsOptional(byte[] contents) {
		return contents == null ? null : InternalWithContents(contents);
	}

	internal static DerOctetString InternalFromContents(byte[] contents) {
		return contents.Length < 1 ? Empty : new DerOctetString(Arrays.Clone(contents));
	}

	internal static DerOctetString InternalWithContents(byte[] contents) {
		return contents.Length < 1 ? Empty : new DerOctetString(contents);
	}

	/*
	 * Base constructor.
	 *
	 * @param string the octets making up the octet string.
	 */
	public DerOctetString(byte[] @string) : base(@string) {
	}

	/*
	 * Constructor from the encoding of an ASN.1 object.
	 *
	 * @param obj the object to be encoded.
	 */
	public DerOctetString(Asn1Encodable obj) : base(obj.ToAsn1Object().GetEncoded(IAsn1Encoding.DER)) {
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, @string.Length);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.OCTET_STRING, @string);
	}

	internal override Asn1Object ToDERObject() {
		return this;
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}

	internal static void Encode(Asn1OutputStream @out, bool withTag, byte[] buf, int off, int len) {
		@out.WriteEncodingDL(withTag, IBerTags.OCTET_STRING, buf, off, len);
	}

	internal static int EncodedLength(bool withTag, int contentsLength) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, contentsLength);
	}
}
