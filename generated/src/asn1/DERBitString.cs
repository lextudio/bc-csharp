namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// A BIT STRING with DER encoding - the first byte contains the count of padding bits included in the byte array's last byte.
/// </summary>
public partial class DerBitString : Asn1BitString {
	public static DerBitString Convert(Asn1BitString bitString) {
		return (DerBitString)bitString.ToDERObject();
	}

	public static DerBitString GetInstance(object obj) {
		return (DerBitString)Asn1BitString.GetInstance(obj);
	}

	public static DerBitString GetInstance(Asn1TaggedObject taggedObject, bool @explicit) {
		return (DerBitString)Asn1BitString.GetInstance(taggedObject, @explicit);
	}

	public static DerBitString GetTagged(Asn1TaggedObject taggedObject, bool @explicit) {
		return (DerBitString)Asn1BitString.GetTagged(taggedObject, @explicit);
	}

	public DerBitString(byte[] data) : this(data, 0) {
	}

	public DerBitString(byte data, int padBits) : base(data, padBits) {
	}

	public DerBitString(byte[] data, int padBits) : base(data, padBits) {
	}

	public DerBitString(int namedBits) : base(namedBits) {
	}

	public DerBitString(Asn1Encodable obj) : base(Asn1BitString.DerEncodedContents(obj), false) {
	}

	internal DerBitString(byte[] contents, bool check) : base(contents, check) {
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, contents.Length);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		int padBits = contents[0] & 0xFF;
		int length = contents.Length;
		int last = length - 1;
		byte lastOctet = contents[last];
		byte lastOctetDER = (byte)((sbyte)contents[last] & (0xFF << padBits));
		if (lastOctet == lastOctetDER) {
			@out.WriteEncodingDL(withTag, IBerTags.BitString, contents);
		}
		else {
			@out.WriteEncodingDL(withTag, IBerTags.BitString, contents, 0, last, lastOctetDER);
		}
	}

	internal override Asn1Object ToDERObject() {
		return this;
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}

	internal static DerBitString FromOctetString(Asn1OctetString octetString) {
		return new DerBitString(octetString.GetOctets(), true);
	}
}
