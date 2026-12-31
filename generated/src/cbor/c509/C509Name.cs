namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using AttributeTypeAndValue = Org.BouncyCastle.Asn1.X500.AttributeTypeAndValue;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using Rdn = Org.BouncyCastle.Asn1.X500.Rdn;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>A C509 Name (Section 3.1.4 of draft-ietf-cose-cbor-encoded-cert-21):</summary>
/// <remarks>
/// <code>
/// Name = [ * RDNAttribute ] / SpecialText
/// RDNAttribute = ( ( attributeType: int, attributeValue: SpecialText ) //
///                  ( attributeType: ~oid, attributeValue: bytes ) )
/// SpecialText = text / bytes / tag
/// </code>
/// For an int-coded attribute the absolute value of the int is the C509 RDN Attributes
/// Registry value and the sign carries the DER string type (positive for utf8String,
/// negative for printableString; attributes that are always IA5String use a
/// non-negative int). Text values are compacted: a string of even length holding only
/// the symbols '0'-'9' and 'a'-'f' becomes a CBOR byte string, and an EUI-64 of the
/// form "HH-HH-HH-HH-HH-HH-HH-HH" (with "HH-HH-HH-FF-FE-HH-HH-HH" reduced to its
/// EUI-48 form) becomes a CBOR tag 48 item. A Name consisting of a single common name
/// attribute of type utf8String is encoded as just the attribute value.
/// <para>
/// Instances always hold both the CBOR encoding and the equivalent <see cref="X500Name"/>,
/// so conversion failures surface at construction rather than at use. A
/// RelativeDistinguishedName with more than one AttributeTypeAndValue has no C509
/// encoding and is rejected.</para>
/// </remarks>
public partial class C509Name {
	/// <summary>CBOR tag for a MAC address, RFC 9542 Section 2.4.</summary>
	private const long TAG_MAC_ADDRESS = 48;

	private readonly byte[] encoded;

	private readonly X500Name x500Name;

	private C509Name(byte[] encoded, X500Name x500Name) {
		this.encoded = encoded;
		this.x500Name = x500Name;
	}

	/// <summary>Parse a C509 Name from its complete CBOR encoding.</summary>
	public static C509Name GetInstance(byte[] cborEncoding) {
		CborDecoder @in = new CborDecoder(cborEncoding);
		C509Name name = Parse(false, @in);
		@in.ExpectEnd();
		return name;
	}

	/// <summary>
	/// Parse a C509 Name from a decoder, validating it fully and materializing the
	/// X.500 view.
	/// </summary>
	/// <param name="nativeForm">
	/// true if the name is part of a natively signed structure, where
	///        an unregistered attribute type is read as its stand-in (see
	///        <see cref="C509UnregisteredCodes"/>).
	/// </param>
	internal static C509Name Parse(bool nativeForm, CborDecoder @in) {
		byte[] encoded = @in.ReadEncodedItem();
		return new C509Name(encoded, ToX500Name(nativeForm, encoded));
	}

	/// <summary>Build the C509 form of an X.500 name.</summary>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the name cannot be represented in C509 -
	///         only names whose RDNs are all single-valued can be.
	/// </remarks>
	public static C509Name FromX500Name(X500Name name) {
		return FromX500Name(false, name);
	}

	/// <summary>
	/// Build the C509 form of an X.500 name, writing a stand-in attribute type as the
	/// unregistered int it represents when the name is for a natively signed structure.
	/// </summary>
	internal static C509Name FromX500Name(bool nativeForm, X500Name name) {
		try {
			byte[] encoded = EncodeX500Name(nativeForm, name);
			return new C509Name(encoded, name);
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalArgumentException("unable to encode name: " + e.Message, e);
		}
	}

	/// <summary>Return the X.500 view of this name.</summary>
	public virtual X500Name ToX500Name() {
		return x500Name;
	}

	/// <summary>Return the CBOR encoding of this name.</summary>
	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(encoded);
		}
	}

	internal virtual void EncodeTo(CborEncoder @out) {
		@out.WriteEncoded(encoded);
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (!(o is C509Name)) {
			return false;
		}
		return Arrays.AreEqual(encoded, ((C509Name)o).encoded);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(encoded);
	}

	/*
	 * X500Name -> CBOR
	 */
	private static byte[] EncodeX500Name(bool nativeForm, X500Name name) {
		Rdn[] rdns = name.RDNs;
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder @out = new CborEncoder(bOut);
		// single common name attribute of type utf8String collapses to its value
		if (rdns.Length == 1 && !rdns[0].IsMultiValued) {
			AttributeTypeAndValue atv = rdns[0].First;
			long? code = C509AttributeType.GetValue(atv.Type);
			if (code != null && code.LongValue() == C509AttributeType.CommonName && atv.Value is Asn1utf8String) {
				WriteSpecialText(@out, ((Asn1utf8String)atv.Value).String);
				return bOut.ToByteArray();
			}
		}
		int count = 0;
		for (int i = 0; i != rdns.Length; i++) {
			if (rdns[i].IsMultiValued) {
				throw new System.IO.IOException("RelativeDistinguishedName with more than one AttributeTypeAndValue is not supported");
			}
			count += 2;
		}
		@out.WriteArrayHeader(count);
		for (int i = 0; i != rdns.Length; i++) {
			AttributeTypeAndValue atv = rdns[i].First;
			WriteAttribute(nativeForm, @out, atv);
		}
		return bOut.ToByteArray();
	}

	private static void WriteAttribute(bool nativeForm, CborEncoder @out, AttributeTypeAndValue atv) {
		long? code = C509AttributeType.GetValue(atv.Type);
		if (code == null && nativeForm) {
			code = C509UnregisteredCodes.CodeOf(C509UnregisteredCodes.RDN_ATTRIBUTE, atv.Type);
			if (code != null) {
				if (code.LongValue() < 0 || C509AttributeType.GetOID(code.LongValue()) != null) {
					throw new System.IO.IOException("C509 unregistered code identifier " + atv.Type + " does not name an unregistered RDN attribute value");
				}
				if (!(atv.Value is Asn1utf8String) && !(atv.Value is Asn1PrintableString && code.LongValue() > 0)) {
					// there is no ~oid form to fall back to
					throw new System.IO.IOException("C509 unregistered RDN attribute " + Strings.Of(code) + " takes a utf8String or printableString value");
				}
			}
		}
		Asn1Encodable value = atv.Value;
		if (code != null) {
			long c = code.LongValue();
			if (C509AttributeType.IsAlwaysIA5String(c)) {
				if (value is Asn1ia5String) {
					@out.WriteInteger(c);
					WriteSpecialText(@out, ((Asn1ia5String)value).String);
					return;
				}
			}
			else if (value is Asn1utf8String) {
				@out.WriteInteger(c);
				WriteSpecialText(@out, ((Asn1utf8String)value).String);
				return;
			}
			else if (value is Asn1PrintableString && c > 0) {
				@out.WriteInteger(-c);
				WriteSpecialText(@out, ((Asn1PrintableString)value).String);
				return;
			}
		}
		// generic form: (attributeType: ~oid, attributeValue: bytes)
		@out.WriteByteString(C509Oids.ToContents(atv.Type));
		@out.WriteByteString(value.ToAsn1Object().GetEncoded(IAsn1Encoding.Der));
	}

	internal static void WriteSpecialText(CborEncoder @out, string text) {
		if (IsHexString(text)) {
			@out.WriteByteString(Hex.DecodeStrict(text));
			return;
		}
		byte[] eui = ParseEUI64(text);
		if (eui != null) {
			@out.WriteTag(TAG_MAC_ADDRESS);
			@out.WriteByteString(eui);
			return;
		}
		@out.WriteTextString(text);
	}

	private static bool IsHexString(string s) {
		int len = s.Length;
		if (len < 2 || (len & 1) != 0) {
			return false;
		}
		for (int i = 0; i != len; i++) {
			char c = s[i];
			if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
				return false;
			}
		}
		return true;
	}

	/// <summary>
	/// Return the tag 48 content for a text string holding an EUI-64 of the form
	/// "HH-HH-HH-HH-HH-HH-HH-HH" where each H is one of '0'-'9' or 'A'-'F': 6 octets
	/// when the middle octets are FF-FE (an encapsulated EUI-48), 8 octets otherwise,
	/// or null when the text is not of that form.
	/// </summary>
	private static byte[] ParseEUI64(string s) {
		if (s.Length != 23) {
			return null;
		}
		byte[] raw = new byte[8];
		for (int i = 0; i != 8; i++) {
			int off = i * 3;
			if (i != 7 && s[off + 2] != '-') {
				return null;
			}
			int hi = HexUpper(s[off]);
			int lo = HexUpper(s[off + 1]);
			if (hi < 0 || lo < 0) {
				return null;
			}
			raw[i] = (byte)((hi << 4) | lo);
		}
		if (raw[3] == unchecked((byte)(0xFF)) && raw[4] == unchecked((byte)(0xFE))) {
			byte[] eui48 = new byte[6];
			JavaSystem.Arraycopy(raw, 0, eui48, 0, 3);
			JavaSystem.Arraycopy(raw, 5, eui48, 3, 3);
			return eui48;
		}
		return raw;
	}

	private static int HexUpper(char c) {
		if (c >= '0' && c <= '9') {
			return c - '0';
		}
		if (c >= 'A' && c <= 'F') {
			return c - 'A' + 10;
		}
		return -1;
	}

	/*
	 * CBOR -> X500Name
	 */
	private static X500Name ToX500Name(bool nativeForm, byte[] encoded) {
		CborDecoder @in = new CborDecoder(encoded);
		int major = @in.PeekMajorType();
		if (major != CborType.Array) {
			// single common name attribute of type utf8String
			string cn = ReadSpecialText(@in);
			@in.ExpectEnd();
			return BuildX500Name(new AttributeTypeAndValue[] { new AttributeTypeAndValue(C509AttributeType.GetOID(C509AttributeType.CommonName), new DerUtf8String(cn)) });
		}
		int count = @in.ReadArrayHeader();
		if ((count & 1) != 0) {
			throw new System.IO.IOException("C509 Name array must hold (attributeType, attributeValue) pairs");
		}
		AttributeTypeAndValue[] atvs = new AttributeTypeAndValue[count / 2];
		for (int i = 0; i != atvs.Length; i++) {
			atvs[i] = ReadAttribute(nativeForm, @in);
		}
		@in.ExpectEnd();
		return BuildX500Name(atvs);
	}

	private static AttributeTypeAndValue ReadAttribute(bool nativeForm, CborDecoder @in) {
		int major = @in.PeekMajorType();
		if (major == CborType.UnsignedInteger || major == CborType.NegativeInteger) {
			long typeValue = @in.ReadInteger();
			long code = typeValue < 0 ? -typeValue : typeValue;
			if (code < 0) {
				// only -2^63 survives negation, and the registry range is 0 to 2^63 - 1 (Section 8.6)
				throw new System.IO.IOException("C509 RDN attribute value out of range: " + typeValue);
			}
			DerObjectIdentifier oid = C509AttributeType.GetOID(code);
			if (oid == null) {
				if (!nativeForm) {
					throw new System.IO.IOException("unknown C509 RDN attribute value: " + code);
				}
				oid = C509UnregisteredCodes.ToOID(C509UnregisteredCodes.RDN_ATTRIBUTE, code);
			}
			string text = ReadSpecialText(@in);
			Asn1Encodable value;
			if (C509AttributeType.IsAlwaysIA5String(code)) {
				if (typeValue < 0) {
					throw new System.IO.IOException("C509 RDN attribute " + code + " is always IA5String and must be non-negative");
				}
				value = new DerIA5String(text);
			}
			else if (typeValue < 0) {
				value = new DerPrintableString(text);
			}
			else {
				value = new DerUtf8String(text);
			}
			return new AttributeTypeAndValue(oid, value);
		}
		if (major == CborType.ByteString) {
			DerObjectIdentifier oid = C509Oids.FromContents(@in.ReadByteString());
			C509UnregisteredCodes.CheckNotStandIn(nativeForm, oid);
			byte[] valueEncoding = @in.ReadByteString();
			Asn1Object value;
			try {
				value = Asn1Object.FromByteArray(valueEncoding);
			}
			catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
				throw Exceptions.IoException("malformed C509 RDN attribute value", e);
			}
			return new AttributeTypeAndValue(oid, value);
		}
		throw new System.IO.IOException("C509 RDN attribute type expected, found major type " + major);
	}

	/// <summary>
	/// Read a SpecialText item, returning the text it stands for: a byte string is
	/// lowercase hex, a tag 48 MAC address is its EUI-64 text form, and a text string
	/// is itself.
	/// </summary>
	internal static string ReadSpecialText(CborDecoder @in) {
		int major = @in.PeekMajorType();
		if (major == CborType.TextString) {
			return @in.ReadTextString();
		}
		if (major == CborType.ByteString) {
			byte[] contents = @in.ReadByteString();
			if (contents.Length == 0) {
				throw new System.IO.IOException("C509 SpecialText byte string cannot be empty");
			}
			// -DM Hex.toHexString
			return Hex.ToHexString(contents);
		}
		if (major == CborType.Tag) {
			long tag = @in.ReadTag();
			if (tag != TAG_MAC_ADDRESS) {
				throw new System.IO.IOException("C509 SpecialText with unsupported tag " + tag);
			}
			byte[] mac = @in.ReadByteString();
			if (mac.Length == 6) {
				return FormatEUI(new byte[] { mac[0], mac[1], mac[2], unchecked((byte)(0xFF)), unchecked((byte)(0xFE)), mac[3], mac[4], mac[5] });
			}
			if (mac.Length == 8) {
				return FormatEUI(mac);
			}
			throw new System.IO.IOException("C509 tagged MAC address must hold 6 or 8 octets");
		}
		throw new System.IO.IOException("C509 SpecialText expected, found major type " + major);
	}

	private static string FormatEUI(byte[] raw) {
		StringBuffer sb = new StringBuffer(23);
		for (int i = 0; i != raw.Length; i++) {
			if (i != 0) {
				sb.Append('-');
			}
			// -DM Hex.toHexString
			sb.Append(global::Org.BouncyCastle.Utilities.Strings.ToUpperCase(Hex.ToHexString(raw, i, 1)));
		}
		return sb.ToString();
	}

	private static X500Name BuildX500Name(AttributeTypeAndValue[] atvs) {
		Rdn[] rdns = new Rdn[atvs.Length];
		for (int i = 0; i != atvs.Length; i++) {
			rdns[i] = new Rdn(atvs[i]);
		}
		return new X500Name(rdns);
	}
}
