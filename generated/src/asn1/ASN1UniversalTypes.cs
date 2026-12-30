namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

internal sealed partial class Asn1UniversalTypes {
	private Asn1UniversalTypes() {
	}

	internal static Asn1UniversalType Get(int tagNumber) {
		switch (tagNumber) {
		case IBerTags.BOOLEAN:
			return DerBoolean.TYPE;
		case IBerTags.INTEGER:
			return DerInteger.TYPE;
		case IBerTags.BIT_STRING:
			return DerBitString.TYPE;
		case IBerTags.OCTET_STRING:
			return Asn1OctetString.TYPE;
		case IBerTags.NULL:
			return Asn1Null.TYPE;
		case IBerTags.OBJECT_IDENTIFIER:
			return DerObjectIdentifier.TYPE;
		case IBerTags.OBJECT_DESCRIPTOR:
			// [UNIVERSAL 7] IMPLICIT GraphicString
			return Asn1ObjectDescriptor.TYPE;
		case IBerTags.EXTERNAL:
			return Asn1External.TYPE;
		case IBerTags.ENUMERATED:
			return DerEnumerated.TYPE;
		case IBerTags.UTF8_STRING:
			// [UNIVERSAL 12] IMPLICIT OCTET STRING (encode as if)
			return Asn1utf8String.TYPE;
		case IBerTags.RELATIVE_OID:
			return Asn1RelativeOid.TYPE;
		case IBerTags.SEQUENCE:
			return Asn1Sequence.TYPE;
		case IBerTags.SET:
			return Asn1Set.TYPE;
		case IBerTags.NUMERIC_STRING:
			// [UNIVERSAL 18] IMPLICIT OCTET STRING (encode as if)
			return Asn1NumericString.TYPE;
		case IBerTags.PRINTABLE_STRING:
			// [UNIVERSAL 19] IMPLICIT OCTET STRING (encode as if)
			return Asn1PrintableString.TYPE;
		case IBerTags.T61_STRING:
			// [UNIVERSAL 20] IMPLICIT OCTET STRING (encode as if)
			return Asn1t61String.TYPE;
		case IBerTags.VIDEOTEX_STRING:
			// [UNIVERSAL 21] IMPLICIT OCTET STRING (encode as if)
			return Asn1VideotexString.TYPE;
		case IBerTags.IA5_STRING:
			// [UNIVERSAL 22] IMPLICIT OCTET STRING (encode as if)
			return Asn1ia5String.TYPE;
		case IBerTags.UTC_TIME:
			// [UNIVERSAL 23] IMPLICIT VisibleString (restricted values)
			return Asn1UtcTime.TYPE;
		case IBerTags.GENERALIZED_TIME:
			// [UNIVERSAL 24] IMPLICIT VisibleString (restricted values)
			return Asn1GeneralizedTime.TYPE;
		case IBerTags.GRAPHIC_STRING:
			// [UNIVERSAL 25] IMPLICIT OCTET STRING (encode as if)
			return Asn1GraphicString.TYPE;
		case IBerTags.VISIBLE_STRING:
			// [UNIVERSAL 26] IMPLICIT OCTET STRING (encode as if)
			return Asn1VisibleString.TYPE;
		case IBerTags.GENERAL_STRING:
			// [UNIVERSAL 27] IMPLICIT OCTET STRING (encode as if)
			return Asn1GeneralString.TYPE;
		case IBerTags.UNIVERSAL_STRING:
			// [UNIVERSAL 28] IMPLICIT OCTET STRING (encode as if)
			return Asn1UniversalString.TYPE;
		case IBerTags.BMP_STRING:
			// [UNIVERSAL 30] IMPLICIT OCTET STRING (encode as if)
			return Asn1bmpString.TYPE;
		case IBerTags.REAL:
		case IBerTags.EMBEDDED_PDV:
		case IBerTags.UNRESTRICTED_STRING:
		default:
			return null;
		}
	}
}
