namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

public partial interface IBerTags {
	// 0x00: Reserved for use by the encoding rules
	public const int BOOLEAN = 0x01;

	public const int INTEGER = 0x02;

	public const int BIT_STRING = 0x03;

	public const int OCTET_STRING = 0x04;

	public const int NULL = 0x05;

	public const int OBJECT_IDENTIFIER = 0x06;

	public const int OBJECT_DESCRIPTOR = 0x07;

	public const int EXTERNAL = 0x08;

	public const int REAL = 0x09;

	public const int ENUMERATED = 0x0a;

	// decimal 10
	public const int EMBEDDED_PDV = 0x0b;

	// decimal 11
	public const int UTF8_STRING = 0x0c;

	// decimal 12
	public const int RELATIVE_OID = 0x0d;

	// decimal 13
	public const int TIME = 0x0e;

	// 0x0f: Reserved for future editions of this Recommendation | International Standard
	public const int SEQUENCE = 0x10;

	// decimal 16
	public const int SEQUENCE_OF = 0x10;

	// for completeness - used to model a SEQUENCE of the same type.
	public const int SET = 0x11;

	// decimal 17
	public const int SET_OF = 0x11;

	// for completeness - used to model a SET of the same type.
	public const int NUMERIC_STRING = 0x12;

	// decimal 18
	public const int PRINTABLE_STRING = 0x13;

	// decimal 19
	public const int T61_STRING = 0x14;

	// decimal 20
	public const int VIDEOTEX_STRING = 0x15;

	// decimal 21
	public const int IA5_STRING = 0x16;

	// decimal 22
	public const int UTC_TIME = 0x17;

	// decimal 23
	public const int GENERALIZED_TIME = 0x18;

	// decimal 24
	public const int GRAPHIC_STRING = 0x19;

	// decimal 25
	public const int VISIBLE_STRING = 0x1a;

	// decimal 26
	public const int GENERAL_STRING = 0x1b;

	// decimal 27
	public const int UNIVERSAL_STRING = 0x1c;

	// decimal 28
	public const int UNRESTRICTED_STRING = 0x1d;

	// decimal 29
	public const int BMP_STRING = 0x1e;

	// decimal 30
	public const int DATE = 0x1f;

	public const int TIME_OF_DAY = 0x20;

	public const int DATE_TIME = 0x21;

	public const int DURATION = 0x22;

	public const int OBJECT_IDENTIFIER_IRI = 0x23;

	public const int RELATIVE_OID_IRI = 0x24;

	// 0x25..: Reserved for addenda to this Recommendation | International Standard
	public const int CONSTRUCTED = 0x20;

	// decimal 32
	public const int UNIVERSAL = 0x00;

	// decimal 32
	public const int APPLICATION = 0x40;

	// decimal 64
	public const int TAGGED = 0x80;

	// decimal 128 - maybe should deprecate this.
	public const int CONTEXT_SPECIFIC = 0x80;

	// decimal 128
	public const int PRIVATE = 0xC0;

	// decimal 192
	public const int FLAGS = 0xE0;
}
