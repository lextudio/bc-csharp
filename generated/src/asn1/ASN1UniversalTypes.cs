namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

internal sealed partial class Asn1UniversalTypes {
	private Asn1UniversalTypes() {
	}

	internal static Asn1UniversalType Get(int tagNumber) {
		switch (tagNumber) {
		case IBerTags.Boolean:
			return DerBoolean.TYPE;
		case IBerTags.Integer:
			return DerInteger.TYPE;
		case IBerTags.BitString:
			return DerBitString.TYPE;
		case IBerTags.OctetString:
			return Asn1OctetString.TYPE;
		case IBerTags.NULL:
			return Asn1Null.TYPE;
		case IBerTags.ObjectIdentifier:
			return DerObjectIdentifier.TYPE;
		case IBerTags.ObjectDescriptor:
			// [UNIVERSAL 7] IMPLICIT GraphicString
			return Asn1ObjectDescriptor.TYPE;
		case IBerTags.External:
			return Asn1External.TYPE;
		case IBerTags.Enumerated:
			return DerEnumerated.TYPE;
		case IBerTags.Utf8String:
			// [UNIVERSAL 12] IMPLICIT OCTET STRING (encode as if)
			return Asn1utf8String.TYPE;
		case IBerTags.RelativeOid:
			return Asn1RelativeOid.TYPE;
		case IBerTags.Sequence:
			return Asn1Sequence.TYPE;
		case IBerTags.Set:
			return Asn1Set.TYPE;
		case IBerTags.NumericString:
			// [UNIVERSAL 18] IMPLICIT OCTET STRING (encode as if)
			return Asn1NumericString.TYPE;
		case IBerTags.PrintableString:
			// [UNIVERSAL 19] IMPLICIT OCTET STRING (encode as if)
			return Asn1PrintableString.TYPE;
		case IBerTags.T61String:
			// [UNIVERSAL 20] IMPLICIT OCTET STRING (encode as if)
			return Asn1t61String.TYPE;
		case IBerTags.VideotexString:
			// [UNIVERSAL 21] IMPLICIT OCTET STRING (encode as if)
			return Asn1VideotexString.TYPE;
		case IBerTags.Ia5String:
			// [UNIVERSAL 22] IMPLICIT OCTET STRING (encode as if)
			return Asn1ia5String.TYPE;
		case IBerTags.UtcTime:
			// [UNIVERSAL 23] IMPLICIT VisibleString (restricted values)
			return Asn1UtcTime.TYPE;
		case IBerTags.GeneralizedTime:
			// [UNIVERSAL 24] IMPLICIT VisibleString (restricted values)
			return Asn1GeneralizedTime.TYPE;
		case IBerTags.GraphicString:
			// [UNIVERSAL 25] IMPLICIT OCTET STRING (encode as if)
			return Asn1GraphicString.TYPE;
		case IBerTags.VisibleString:
			// [UNIVERSAL 26] IMPLICIT OCTET STRING (encode as if)
			return Asn1VisibleString.TYPE;
		case IBerTags.GeneralString:
			// [UNIVERSAL 27] IMPLICIT OCTET STRING (encode as if)
			return Asn1GeneralString.TYPE;
		case IBerTags.UniversalString:
			// [UNIVERSAL 28] IMPLICIT OCTET STRING (encode as if)
			return Asn1UniversalString.TYPE;
		case IBerTags.BmpString:
			// [UNIVERSAL 30] IMPLICIT OCTET STRING (encode as if)
			return Asn1bmpString.TYPE;
		case IBerTags.Real:
		case IBerTags.EmbeddedPdv:
		case IBerTags.UnrestrictedString:
		default:
			return null;
		}
	}
}
