namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

public partial interface IBerTags {
	// 0x00: Reserved for use by the encoding rules
	public const int Boolean = 0x01;

	public const int Integer = 0x02;

	public const int BitString = 0x03;

	public const int OctetString = 0x04;

	public const int NULL = 0x05;

	public const int ObjectIdentifier = 0x06;

	public const int ObjectDescriptor = 0x07;

	public const int External = 0x08;

	public const int Real = 0x09;

	public const int Enumerated = 0x0a;

	// decimal 10
	public const int EmbeddedPdv = 0x0b;

	// decimal 11
	public const int Utf8String = 0x0c;

	// decimal 12
	public const int RelativeOid = 0x0d;

	// decimal 13
	public const int Time = 0x0e;

	// 0x0f: Reserved for future editions of this Recommendation | International Standard
	public const int Sequence = 0x10;

	// decimal 16
	public const int SequenceOf = 0x10;

	// for completeness - used to model a SEQUENCE of the same type.
	public const int Set = 0x11;

	// decimal 17
	public const int SetOf = 0x11;

	// for completeness - used to model a SET of the same type.
	public const int NumericString = 0x12;

	// decimal 18
	public const int PrintableString = 0x13;

	// decimal 19
	public const int T61String = 0x14;

	// decimal 20
	public const int VideotexString = 0x15;

	// decimal 21
	public const int Ia5String = 0x16;

	// decimal 22
	public const int UtcTime = 0x17;

	// decimal 23
	public const int GeneralizedTime = 0x18;

	// decimal 24
	public const int GraphicString = 0x19;

	// decimal 25
	public const int VisibleString = 0x1a;

	// decimal 26
	public const int GeneralString = 0x1b;

	// decimal 27
	public const int UniversalString = 0x1c;

	// decimal 28
	public const int UnrestrictedString = 0x1d;

	// decimal 29
	public const int BmpString = 0x1e;

	// decimal 30
	public const int Date = 0x1f;

	public const int TimeOfDay = 0x20;

	public const int DateTime = 0x21;

	public const int Duration = 0x22;

	public const int ObjectIdentifierIri = 0x23;

	public const int RelativeOidIri = 0x24;

	// 0x25..: Reserved for addenda to this Recommendation | International Standard
	public const int Constructed = 0x20;

	// decimal 32
	public const int Universal = 0x00;

	// decimal 32
	public const int Application = 0x40;

	// decimal 64
	public const int Tagged = 0x80;

	// decimal 128 - maybe should deprecate this.
	public const int ContextSpecific = 0x80;

	// decimal 128
	public const int Private = 0xC0;

	// decimal 192
	public const int Flags = 0xE0;
}
