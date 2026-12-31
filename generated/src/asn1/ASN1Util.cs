namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

public abstract partial class Asn1Utilities {
	public static Asn1TaggedObject CheckContextTag(Asn1TaggedObject taggedObject, int tagNo) {
		return CheckTag(taggedObject, IBerTags.ContextSpecific, tagNo);
	}

	public static IAsn1TaggedObjectParser CheckContextTag(IAsn1TaggedObjectParser taggedObjectParser, int tagNo) {
		return CheckTag(taggedObjectParser, IBerTags.ContextSpecific, tagNo);
	}

	public static Asn1TaggedObject CheckContextTagClass(Asn1TaggedObject taggedObject) {
		return CheckTagClass(taggedObject, IBerTags.ContextSpecific);
	}

	public static IAsn1TaggedObjectParser CheckContextTagClass(IAsn1TaggedObjectParser taggedObjectParser) {
		return CheckTagClass(taggedObjectParser, IBerTags.ContextSpecific);
	}

	public static Asn1TaggedObject CheckTag(Asn1TaggedObject taggedObject, int tagClass, int tagNo) {
		if (!taggedObject.HasTag(tagClass, tagNo)) {
			string expected = GetTagText(tagClass, tagNo);
			string found = GetTagText(taggedObject);
			throw new System.ArgumentException("Expected " + expected + " tag but found " + found);
		}
		return taggedObject;
	}

	public static IAsn1TaggedObjectParser CheckTag(IAsn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo) {
		if (!taggedObjectParser.HasTag(tagClass, tagNo)) {
			string expected = GetTagText(tagClass, tagNo);
			string found = GetTagText(taggedObjectParser);
			throw new System.ArgumentException("Expected " + expected + " tag but found " + found);
		}
		return taggedObjectParser;
	}

	public static Asn1TaggedObject CheckTagClass(Asn1TaggedObject taggedObject, int tagClass) {
		if (!taggedObject.HasTagClass(tagClass)) {
			string expected = GetTagClassText(tagClass);
			string found = GetTagClassText(taggedObject);
			throw new System.ArgumentException("Expected " + expected + " tag but found " + found);
		}
		return taggedObject;
	}

	public static IAsn1TaggedObjectParser CheckTagClass(IAsn1TaggedObjectParser taggedObjectParser, int tagClass) {
		if (!taggedObjectParser.HasTagClass(tagClass)) {
			string expected = GetTagClassText(tagClass);
			string found = GetTagClassText(taggedObjectParser);
			throw new System.ArgumentException("Expected " + expected + " tag but found " + found);
		}
		return taggedObjectParser;
	}

	public static object GetInstanceChoiceBaseObject(Asn1TaggedObject taggedObject, bool declaredExplicit, string choiceName) {
		if (!declaredExplicit) {
			string message = "Implicit tagging cannot be used with untagged choice type " + choiceName + " (X.680 30.6, 30.8).";
			throw new System.ArgumentException(message);
		}
		if (taggedObject == null) {
			throw new System.ArgumentNullException(null, "'taggedObject' cannot be null");
		}
		return GetExplicitContextBaseObject(taggedObject);
	}

	public static object GetTaggedChoiceBaseObject(Asn1TaggedObject taggedObject, bool declaredExplicit, string choiceName) {
		if (!declaredExplicit) {
			string message = "Implicit tagging cannot be used with untagged choice type " + choiceName + " (X.680 30.6, 30.8).";
			throw new System.ArgumentException(message);
		}
		if (taggedObject == null) {
			throw new System.ArgumentNullException(null, "'taggedObject' cannot be null");
		}
		return taggedObject.ExplicitBaseObject;
	}

	/*
	 * Tag text methods
	 */
	public static string GetTagClassText(Asn1Tag tag) {
		return GetTagClassText(tag.TagClass);
	}

	public static string GetTagClassText(Asn1TaggedObject taggedObject) {
		return GetTagClassText(taggedObject.TagClass);
	}

	public static string GetTagClassText(IAsn1TaggedObjectParser taggedObjectParser) {
		return GetTagClassText(taggedObjectParser.TagClass);
	}

	public static string GetTagClassText(int tagClass) {
		switch (tagClass) {
		case IBerTags.Application:
			return "APPLICATION";
		case IBerTags.ContextSpecific:
			return "CONTEXT";
		case IBerTags.Private:
			return "PRIVATE";
		default:
			return "UNIVERSAL";
		}
	}

	public static string GetTagText(Asn1Tag tag) {
		return GetTagText(tag.TagClass, tag.GetTagNumber());
	}

	public static string GetTagText(Asn1TaggedObject taggedObject) {
		return GetTagText(taggedObject.TagClass, taggedObject.TagNo);
	}

	public static string GetTagText(IAsn1TaggedObjectParser taggedObjectParser) {
		return GetTagText(taggedObjectParser.TagClass, taggedObjectParser.TagNo);
	}

	public static string GetTagText(int tagClass, int tagNo) {
		switch (tagClass) {
		case IBerTags.Application:
			return "[APPLICATION " + tagNo + "]";
		case IBerTags.ContextSpecific:
			return "[CONTEXT " + tagNo + "]";
		case IBerTags.Private:
			return "[PRIVATE " + tagNo + "]";
		default:
			return "[UNIVERSAL " + tagNo + "]";
		}
	}

	/*
	 * Wrappers for ASN1TaggedObject#getExplicitBaseObject
	 */
	public static Asn1Encodable GetExplicitBaseObject(Asn1TaggedObject taggedObject, int tagClass) {
		return CheckTagClass(taggedObject, tagClass).ExplicitBaseObject;
	}

	public static Asn1Encodable GetExplicitBaseObject(Asn1TaggedObject taggedObject, int tagClass, int tagNo) {
		return CheckTag(taggedObject, tagClass, tagNo).ExplicitBaseObject;
	}

	public static Asn1Encodable GetExplicitContextBaseObject(Asn1TaggedObject taggedObject) {
		return GetExplicitBaseObject(taggedObject, IBerTags.ContextSpecific);
	}

	public static Asn1Encodable GetExplicitContextBaseObject(Asn1TaggedObject taggedObject, int tagNo) {
		return GetExplicitBaseObject(taggedObject, IBerTags.ContextSpecific, tagNo);
	}

	public static Asn1Encodable TryGetExplicitBaseObject(Asn1TaggedObject taggedObject, int tagClass) {
		if (!taggedObject.HasTagClass(tagClass)) {
			return null;
		}
		return taggedObject.ExplicitBaseObject;
	}

	public static Asn1Encodable TryGetExplicitBaseObject(Asn1TaggedObject taggedObject, int tagClass, int tagNo) {
		if (!taggedObject.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObject.ExplicitBaseObject;
	}

	public static Asn1Encodable TryGetExplicitContextBaseObject(Asn1TaggedObject taggedObject) {
		return TryGetExplicitBaseObject(taggedObject, IBerTags.ContextSpecific);
	}

	public static Asn1Encodable TryGetExplicitContextBaseObject(Asn1TaggedObject taggedObject, int tagNo) {
		return TryGetExplicitBaseObject(taggedObject, IBerTags.ContextSpecific, tagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObject#getExplicitBaseTagged
	 */
	public static Asn1TaggedObject GetExplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass) {
		return CheckTagClass(taggedObject, tagClass).ExplicitBaseTagged;
	}

	public static Asn1TaggedObject GetExplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass, int tagNo) {
		return CheckTag(taggedObject, tagClass, tagNo).ExplicitBaseTagged;
	}

	public static Asn1TaggedObject GetExplicitContextBaseTagged(Asn1TaggedObject taggedObject) {
		return GetExplicitBaseTagged(taggedObject, IBerTags.ContextSpecific);
	}

	public static Asn1TaggedObject GetExplicitContextBaseTagged(Asn1TaggedObject taggedObject, int tagNo) {
		return GetExplicitBaseTagged(taggedObject, IBerTags.ContextSpecific, tagNo);
	}

	public static Asn1TaggedObject TryGetExplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass) {
		if (!taggedObject.HasTagClass(tagClass)) {
			return null;
		}
		return taggedObject.ExplicitBaseTagged;
	}

	public static Asn1TaggedObject TryGetExplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass, int tagNo) {
		if (!taggedObject.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObject.ExplicitBaseTagged;
	}

	public static Asn1TaggedObject TryGetExplicitContextBaseTagged(Asn1TaggedObject taggedObject) {
		return TryGetExplicitBaseTagged(taggedObject, IBerTags.ContextSpecific);
	}

	public static Asn1TaggedObject TryGetExplicitContextBaseTagged(Asn1TaggedObject taggedObject, int tagNo) {
		return TryGetExplicitBaseTagged(taggedObject, IBerTags.ContextSpecific, tagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObject#getImplicitBaseTagged
	 */
	public static Asn1TaggedObject GetImplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass, int tagNo, int baseTagClass, int baseTagNo) {
		return CheckTag(taggedObject, tagClass, tagNo).GetImplicitBaseTagged(baseTagClass, baseTagNo);
	}

	public static Asn1TaggedObject GetImplicitContextBaseTagged(Asn1TaggedObject taggedObject, int tagNo, int baseTagClass, int baseTagNo) {
		return GetImplicitBaseTagged(taggedObject, IBerTags.ContextSpecific, tagNo, baseTagClass, baseTagNo);
	}

	public static Asn1TaggedObject TryGetImplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass, int tagNo, int baseTagClass, int baseTagNo) {
		if (!taggedObject.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObject.GetImplicitBaseTagged(baseTagClass, baseTagNo);
	}

	public static Asn1TaggedObject TryGetImplicitContextBaseTagged(Asn1TaggedObject taggedObject, int tagNo, int baseTagClass, int baseTagNo) {
		return TryGetImplicitBaseTagged(taggedObject, IBerTags.ContextSpecific, tagNo, baseTagClass, baseTagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObject#getBaseUniversal
	 */
	public static Asn1Object GetBaseUniversal(Asn1TaggedObject taggedObject, int tagClass, int tagNo, bool declaredExplicit, int baseTagNo) {
		return CheckTag(taggedObject, tagClass, tagNo).GetBaseUniversal(declaredExplicit, baseTagNo);
	}

	public static Asn1Object GetContextBaseUniversal(Asn1TaggedObject taggedObject, int tagNo, bool declaredExplicit, int baseTagNo) {
		return GetBaseUniversal(taggedObject, IBerTags.ContextSpecific, tagNo, declaredExplicit, baseTagNo);
	}

	public static Asn1Object TryGetBaseUniversal(Asn1TaggedObject taggedObject, int tagClass, int tagNo, bool declaredExplicit, int baseTagNo) {
		if (!taggedObject.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObject.GetBaseUniversal(declaredExplicit, baseTagNo);
	}

	public static Asn1Object TryGetContextBaseUniversal(Asn1TaggedObject taggedObject, int tagNo, bool declaredExplicit, int baseTagNo) {
		return TryGetBaseUniversal(taggedObject, IBerTags.ContextSpecific, tagNo, declaredExplicit, baseTagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObjectParser#parseExplicitBaseTagged
	 */
	public static IAsn1TaggedObjectParser ParseExplicitBaseTagged(IAsn1TaggedObjectParser taggedObjectParser, int tagClass) {
		return CheckTagClass(taggedObjectParser, tagClass).ParseExplicitBaseTagged();
	}

	public static IAsn1TaggedObjectParser ParseExplicitBaseTagged(IAsn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo) {
		return CheckTag(taggedObjectParser, tagClass, tagNo).ParseExplicitBaseTagged();
	}

	public static IAsn1TaggedObjectParser ParseExplicitContextBaseTagged(IAsn1TaggedObjectParser taggedObjectParser) {
		return ParseExplicitBaseTagged(taggedObjectParser, IBerTags.ContextSpecific);
	}

	public static IAsn1TaggedObjectParser ParseExplicitContextBaseTagged(IAsn1TaggedObjectParser taggedObjectParser, int tagNo) {
		return ParseExplicitBaseTagged(taggedObjectParser, IBerTags.ContextSpecific, tagNo);
	}

	public static IAsn1TaggedObjectParser TryParseExplicitBaseTagged(IAsn1TaggedObjectParser taggedObjectParser, int tagClass) {
		if (!taggedObjectParser.HasTagClass(tagClass)) {
			return null;
		}
		return taggedObjectParser.ParseExplicitBaseTagged();
	}

	public static IAsn1TaggedObjectParser TryParseExplicitBaseTagged(IAsn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo) {
		if (!taggedObjectParser.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObjectParser.ParseExplicitBaseTagged();
	}

	public static IAsn1TaggedObjectParser TryParseExplicitContextBaseTagged(IAsn1TaggedObjectParser taggedObjectParser) {
		return TryParseExplicitBaseTagged(taggedObjectParser, IBerTags.ContextSpecific);
	}

	public static IAsn1TaggedObjectParser TryParseExplicitContextBaseTagged(IAsn1TaggedObjectParser taggedObjectParser, int tagNo) {
		return TryParseExplicitBaseTagged(taggedObjectParser, IBerTags.ContextSpecific, tagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObjectParser#parseImplicitBaseTagged
	 */
	public static IAsn1TaggedObjectParser ParseImplicitBaseTagged(IAsn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo, int baseTagClass, int baseTagNo) {
		return CheckTag(taggedObjectParser, tagClass, tagNo).ParseImplicitBaseTagged(baseTagClass, baseTagNo);
	}

	public static IAsn1TaggedObjectParser ParseImplicitContextBaseTagged(IAsn1TaggedObjectParser taggedObjectParser, int tagNo, int baseTagClass, int baseTagNo) {
		return ParseImplicitBaseTagged(taggedObjectParser, IBerTags.ContextSpecific, tagNo, baseTagClass, baseTagNo);
	}

	public static IAsn1TaggedObjectParser TryParseImplicitBaseTagged(IAsn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo, int baseTagClass, int baseTagNo) {
		if (!taggedObjectParser.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObjectParser.ParseImplicitBaseTagged(baseTagClass, baseTagNo);
	}

	public static IAsn1TaggedObjectParser TryParseImplicitContextBaseTagged(IAsn1TaggedObjectParser taggedObjectParser, int tagNo, int baseTagClass, int baseTagNo) {
		return TryParseImplicitBaseTagged(taggedObjectParser, IBerTags.ContextSpecific, tagNo, baseTagClass, baseTagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObjectParser#parseBaseUniversal
	 */
	public static IAsn1Convertible ParseBaseUniversal(IAsn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo, bool declaredExplicit, int baseTagNo) {
		return CheckTag(taggedObjectParser, tagClass, tagNo).ParseBaseUniversal(declaredExplicit, baseTagNo);
	}

	public static IAsn1Convertible ParseContextBaseUniversal(IAsn1TaggedObjectParser taggedObjectParser, int tagNo, bool declaredExplicit, int baseTagNo) {
		return ParseBaseUniversal(taggedObjectParser, IBerTags.ContextSpecific, tagNo, declaredExplicit, baseTagNo);
	}

	public static IAsn1Convertible TryParseBaseUniversal(IAsn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo, bool declaredExplicit, int baseTagNo) {
		if (!taggedObjectParser.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObjectParser.ParseBaseUniversal(declaredExplicit, baseTagNo);
	}

	public static IAsn1Convertible TryParseContextBaseUniversal(IAsn1TaggedObjectParser taggedObjectParser, int tagNo, bool declaredExplicit, int baseTagNo) {
		return TryParseBaseUniversal(taggedObjectParser, IBerTags.ContextSpecific, tagNo, declaredExplicit, baseTagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObjectParser#parseExplicitBaseObject
	 */
	public static IAsn1Convertible ParseExplicitBaseObject(IAsn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo) {
		return CheckTag(taggedObjectParser, tagClass, tagNo).ParseExplicitBaseObject();
	}

	public static IAsn1Convertible ParseExplicitContextBaseObject(IAsn1TaggedObjectParser taggedObjectParser, int tagNo) {
		return ParseExplicitBaseObject(taggedObjectParser, IBerTags.ContextSpecific, tagNo);
	}

	public static IAsn1Convertible TryParseExplicitBaseObject(IAsn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo) {
		if (!taggedObjectParser.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObjectParser.ParseExplicitBaseObject();
	}

	public static IAsn1Convertible TryParseExplicitContextBaseObject(IAsn1TaggedObjectParser taggedObjectParser, int tagNo) {
		return TryParseExplicitBaseObject(taggedObjectParser, IBerTags.ContextSpecific, tagNo);
	}
}
