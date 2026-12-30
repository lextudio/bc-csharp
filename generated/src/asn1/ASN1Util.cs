namespace Org.BouncyCastle.Asn1;

using Sharpen;

public abstract partial class Asn1Utilities {
	internal static Asn1TaggedObject CheckContextTag(Asn1TaggedObject taggedObject, int tagNo) {
		return CheckTag(taggedObject, IBerTags.CONTEXT_SPECIFIC, tagNo);
	}

	internal static Asn1TaggedObjectParser CheckContextTag(Asn1TaggedObjectParser taggedObjectParser, int tagNo) {
		return CheckTag(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC, tagNo);
	}

	internal static Asn1TaggedObject CheckContextTagClass(Asn1TaggedObject taggedObject) {
		return CheckTagClass(taggedObject, IBerTags.CONTEXT_SPECIFIC);
	}

	internal static Asn1TaggedObjectParser CheckContextTagClass(Asn1TaggedObjectParser taggedObjectParser) {
		return CheckTagClass(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC);
	}

	internal static Asn1TaggedObject CheckTag(Asn1TaggedObject taggedObject, int tagClass, int tagNo) {
		if (!taggedObject.HasTag(tagClass, tagNo)) {
			string expected = GetTagText(tagClass, tagNo);
			string found = GetTagText(taggedObject);
			throw new System.ArgumentException("Expected " + expected + " tag but found " + found);
		}
		return taggedObject;
	}

	internal static Asn1TaggedObjectParser CheckTag(Asn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo) {
		if (!taggedObjectParser.HasTag(tagClass, tagNo)) {
			string expected = GetTagText(tagClass, tagNo);
			string found = GetTagText(taggedObjectParser);
			throw new System.ArgumentException("Expected " + expected + " tag but found " + found);
		}
		return taggedObjectParser;
	}

	internal static Asn1TaggedObject CheckTagClass(Asn1TaggedObject taggedObject, int tagClass) {
		if (!taggedObject.HasTagClass(tagClass)) {
			string expected = GetTagClassText(tagClass);
			string found = GetTagClassText(taggedObject);
			throw new System.ArgumentException("Expected " + expected + " tag but found " + found);
		}
		return taggedObject;
	}

	internal static Asn1TaggedObjectParser CheckTagClass(Asn1TaggedObjectParser taggedObjectParser, int tagClass) {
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
		return taggedObject.GetExplicitBaseObject();
	}

	/*
	 * Tag text methods
	 */
	internal static string GetTagClassText(Asn1Tag tag) {
		return GetTagClassText(tag.TagClass);
	}

	public static string GetTagClassText(Asn1TaggedObject taggedObject) {
		return GetTagClassText(taggedObject.TagClass);
	}

	public static string GetTagClassText(Asn1TaggedObjectParser taggedObjectParser) {
		return GetTagClassText(taggedObjectParser.TagClass);
	}

	public static string GetTagClassText(int tagClass) {
		switch (tagClass) {
		case IBerTags.APPLICATION:
			return "APPLICATION";
		case IBerTags.CONTEXT_SPECIFIC:
			return "CONTEXT";
		case IBerTags.PRIVATE:
			return "PRIVATE";
		default:
			return "UNIVERSAL";
		}
	}

	internal static string GetTagText(Asn1Tag tag) {
		return GetTagText(tag.TagClass, tag.GetTagNumber());
	}

	public static string GetTagText(Asn1TaggedObject taggedObject) {
		return GetTagText(taggedObject.TagClass, taggedObject.TagNo);
	}

	public static string GetTagText(Asn1TaggedObjectParser taggedObjectParser) {
		return GetTagText(taggedObjectParser.TagClass, taggedObjectParser.TagNo);
	}

	public static string GetTagText(int tagClass, int tagNo) {
		switch (tagClass) {
		case IBerTags.APPLICATION:
			return "[APPLICATION " + tagNo + "]";
		case IBerTags.CONTEXT_SPECIFIC:
			return "[CONTEXT " + tagNo + "]";
		case IBerTags.PRIVATE:
			return "[PRIVATE " + tagNo + "]";
		default:
			return "[UNIVERSAL " + tagNo + "]";
		}
	}

	/*
	 * Wrappers for ASN1TaggedObject#getExplicitBaseObject
	 */
	public static Asn1Encodable GetExplicitBaseObject(Asn1TaggedObject taggedObject, int tagClass) {
		return CheckTagClass(taggedObject, tagClass).GetExplicitBaseObject();
	}

	public static Asn1Encodable GetExplicitBaseObject(Asn1TaggedObject taggedObject, int tagClass, int tagNo) {
		return CheckTag(taggedObject, tagClass, tagNo).GetExplicitBaseObject();
	}

	public static Asn1Encodable GetExplicitContextBaseObject(Asn1TaggedObject taggedObject) {
		return GetExplicitBaseObject(taggedObject, IBerTags.CONTEXT_SPECIFIC);
	}

	public static Asn1Encodable GetExplicitContextBaseObject(Asn1TaggedObject taggedObject, int tagNo) {
		return GetExplicitBaseObject(taggedObject, IBerTags.CONTEXT_SPECIFIC, tagNo);
	}

	public static Asn1Encodable TryGetExplicitBaseObject(Asn1TaggedObject taggedObject, int tagClass) {
		if (!taggedObject.HasTagClass(tagClass)) {
			return null;
		}
		return taggedObject.GetExplicitBaseObject();
	}

	public static Asn1Encodable TryGetExplicitBaseObject(Asn1TaggedObject taggedObject, int tagClass, int tagNo) {
		if (!taggedObject.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObject.GetExplicitBaseObject();
	}

	public static Asn1Encodable TryGetExplicitContextBaseObject(Asn1TaggedObject taggedObject) {
		return TryGetExplicitBaseObject(taggedObject, IBerTags.CONTEXT_SPECIFIC);
	}

	public static Asn1Encodable TryGetExplicitContextBaseObject(Asn1TaggedObject taggedObject, int tagNo) {
		return TryGetExplicitBaseObject(taggedObject, IBerTags.CONTEXT_SPECIFIC, tagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObject#getExplicitBaseTagged
	 */
	public static Asn1TaggedObject GetExplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass) {
		return CheckTagClass(taggedObject, tagClass).GetExplicitBaseTagged();
	}

	public static Asn1TaggedObject GetExplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass, int tagNo) {
		return CheckTag(taggedObject, tagClass, tagNo).GetExplicitBaseTagged();
	}

	public static Asn1TaggedObject GetExplicitContextBaseTagged(Asn1TaggedObject taggedObject) {
		return GetExplicitBaseTagged(taggedObject, IBerTags.CONTEXT_SPECIFIC);
	}

	public static Asn1TaggedObject GetExplicitContextBaseTagged(Asn1TaggedObject taggedObject, int tagNo) {
		return GetExplicitBaseTagged(taggedObject, IBerTags.CONTEXT_SPECIFIC, tagNo);
	}

	public static Asn1TaggedObject TryGetExplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass) {
		if (!taggedObject.HasTagClass(tagClass)) {
			return null;
		}
		return taggedObject.GetExplicitBaseTagged();
	}

	public static Asn1TaggedObject TryGetExplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass, int tagNo) {
		if (!taggedObject.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObject.GetExplicitBaseTagged();
	}

	public static Asn1TaggedObject TryGetExplicitContextBaseTagged(Asn1TaggedObject taggedObject) {
		return TryGetExplicitBaseTagged(taggedObject, IBerTags.CONTEXT_SPECIFIC);
	}

	public static Asn1TaggedObject TryGetExplicitContextBaseTagged(Asn1TaggedObject taggedObject, int tagNo) {
		return TryGetExplicitBaseTagged(taggedObject, IBerTags.CONTEXT_SPECIFIC, tagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObject#getImplicitBaseTagged
	 */
	public static Asn1TaggedObject GetImplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass, int tagNo, int baseTagClass, int baseTagNo) {
		return CheckTag(taggedObject, tagClass, tagNo).GetImplicitBaseTagged(baseTagClass, baseTagNo);
	}

	public static Asn1TaggedObject GetImplicitContextBaseTagged(Asn1TaggedObject taggedObject, int tagNo, int baseTagClass, int baseTagNo) {
		return GetImplicitBaseTagged(taggedObject, IBerTags.CONTEXT_SPECIFIC, tagNo, baseTagClass, baseTagNo);
	}

	public static Asn1TaggedObject TryGetImplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass, int tagNo, int baseTagClass, int baseTagNo) {
		if (!taggedObject.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObject.GetImplicitBaseTagged(baseTagClass, baseTagNo);
	}

	public static Asn1TaggedObject TryGetImplicitContextBaseTagged(Asn1TaggedObject taggedObject, int tagNo, int baseTagClass, int baseTagNo) {
		return TryGetImplicitBaseTagged(taggedObject, IBerTags.CONTEXT_SPECIFIC, tagNo, baseTagClass, baseTagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObject#getBaseUniversal
	 */
	public static Asn1Object GetBaseUniversal(Asn1TaggedObject taggedObject, int tagClass, int tagNo, bool declaredExplicit, int baseTagNo) {
		return CheckTag(taggedObject, tagClass, tagNo).GetBaseUniversal(declaredExplicit, baseTagNo);
	}

	public static Asn1Object GetContextBaseUniversal(Asn1TaggedObject taggedObject, int tagNo, bool declaredExplicit, int baseTagNo) {
		return GetBaseUniversal(taggedObject, IBerTags.CONTEXT_SPECIFIC, tagNo, declaredExplicit, baseTagNo);
	}

	public static Asn1Object TryGetBaseUniversal(Asn1TaggedObject taggedObject, int tagClass, int tagNo, bool declaredExplicit, int baseTagNo) {
		if (!taggedObject.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObject.GetBaseUniversal(declaredExplicit, baseTagNo);
	}

	public static Asn1Object TryGetContextBaseUniversal(Asn1TaggedObject taggedObject, int tagNo, bool declaredExplicit, int baseTagNo) {
		return TryGetBaseUniversal(taggedObject, IBerTags.CONTEXT_SPECIFIC, tagNo, declaredExplicit, baseTagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObjectParser#parseExplicitBaseTagged
	 */
	public static Asn1TaggedObjectParser ParseExplicitBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagClass) {
		return CheckTagClass(taggedObjectParser, tagClass).ParseExplicitBaseTagged();
	}

	public static Asn1TaggedObjectParser ParseExplicitBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo) {
		return CheckTag(taggedObjectParser, tagClass, tagNo).ParseExplicitBaseTagged();
	}

	public static Asn1TaggedObjectParser ParseExplicitContextBaseTagged(Asn1TaggedObjectParser taggedObjectParser) {
		return ParseExplicitBaseTagged(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC);
	}

	public static Asn1TaggedObjectParser ParseExplicitContextBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagNo) {
		return ParseExplicitBaseTagged(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC, tagNo);
	}

	public static Asn1TaggedObjectParser TryParseExplicitBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagClass) {
		if (!taggedObjectParser.HasTagClass(tagClass)) {
			return null;
		}
		return taggedObjectParser.ParseExplicitBaseTagged();
	}

	public static Asn1TaggedObjectParser TryParseExplicitBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo) {
		if (!taggedObjectParser.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObjectParser.ParseExplicitBaseTagged();
	}

	public static Asn1TaggedObjectParser TryParseExplicitContextBaseTagged(Asn1TaggedObjectParser taggedObjectParser) {
		return TryParseExplicitBaseTagged(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC);
	}

	public static Asn1TaggedObjectParser TryParseExplicitContextBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagNo) {
		return TryParseExplicitBaseTagged(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC, tagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObjectParser#parseImplicitBaseTagged
	 */
	public static Asn1TaggedObjectParser ParseImplicitBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo, int baseTagClass, int baseTagNo) {
		return CheckTag(taggedObjectParser, tagClass, tagNo).ParseImplicitBaseTagged(baseTagClass, baseTagNo);
	}

	public static Asn1TaggedObjectParser ParseImplicitContextBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagNo, int baseTagClass, int baseTagNo) {
		return ParseImplicitBaseTagged(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC, tagNo, baseTagClass, baseTagNo);
	}

	public static Asn1TaggedObjectParser TryParseImplicitBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo, int baseTagClass, int baseTagNo) {
		if (!taggedObjectParser.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObjectParser.ParseImplicitBaseTagged(baseTagClass, baseTagNo);
	}

	public static Asn1TaggedObjectParser TryParseImplicitContextBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagNo, int baseTagClass, int baseTagNo) {
		return TryParseImplicitBaseTagged(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC, tagNo, baseTagClass, baseTagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObjectParser#parseBaseUniversal
	 */
	public static IAsn1Convertible ParseBaseUniversal(Asn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo, bool declaredExplicit, int baseTagNo) {
		return CheckTag(taggedObjectParser, tagClass, tagNo).ParseBaseUniversal(declaredExplicit, baseTagNo);
	}

	public static IAsn1Convertible ParseContextBaseUniversal(Asn1TaggedObjectParser taggedObjectParser, int tagNo, bool declaredExplicit, int baseTagNo) {
		return ParseBaseUniversal(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC, tagNo, declaredExplicit, baseTagNo);
	}

	public static IAsn1Convertible TryParseBaseUniversal(Asn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo, bool declaredExplicit, int baseTagNo) {
		if (!taggedObjectParser.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObjectParser.ParseBaseUniversal(declaredExplicit, baseTagNo);
	}

	public static IAsn1Convertible TryParseContextBaseUniversal(Asn1TaggedObjectParser taggedObjectParser, int tagNo, bool declaredExplicit, int baseTagNo) {
		return TryParseBaseUniversal(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC, tagNo, declaredExplicit, baseTagNo);
	}

	/*
	 * Wrappers for ASN1TaggedObjectParser#parseExplicitBaseObject
	 */
	public static IAsn1Convertible ParseExplicitBaseObject(Asn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo) {
		return CheckTag(taggedObjectParser, tagClass, tagNo).ParseExplicitBaseObject();
	}

	public static IAsn1Convertible ParseExplicitContextBaseObject(Asn1TaggedObjectParser taggedObjectParser, int tagNo) {
		return ParseExplicitBaseObject(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC, tagNo);
	}

	public static IAsn1Convertible TryParseExplicitBaseObject(Asn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo) {
		if (!taggedObjectParser.HasTag(tagClass, tagNo)) {
			return null;
		}
		return taggedObjectParser.ParseExplicitBaseObject();
	}

	public static IAsn1Convertible TryParseExplicitContextBaseObject(Asn1TaggedObjectParser taggedObjectParser, int tagNo) {
		return TryParseExplicitBaseObject(taggedObjectParser, IBerTags.CONTEXT_SPECIFIC, tagNo);
	}
}
