namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * NumericString object - this is an ascii string of characters {0,1,2,3,4,5,6,7,8,9, }.
 * ASN.1 NUMERIC-STRING object.
 * <p>
 * This is an ASCII string of characters {0,1,2,3,4,5,6,7,8,9} + space.
 * <p>
 * See X.680 section 37.2.
 * <p>
 * Explicit character set escape sequences are not allowed.
 */
public abstract partial class Asn1NumericString : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1NumericString.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1NumericString), IBerTags.NUMERIC_STRING);

	/*
	 * Return a Numeric string from the passed in object
	 *
	 * @param obj an ASN1NumericString or an object that can be converted into one.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 * @return an ASN1NumericString instance, or null
	 */
	public static Asn1NumericString GetInstance(object obj) {
		if (obj == null || obj is Asn1NumericString) {
			return (Asn1NumericString)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1NumericString) {
				return (Asn1NumericString)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1NumericString)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/*
	 * Return an Numeric String from a tagged object.
	 *
	 * @param taggedObject the tagged object holding the object we want
	 * @param declaredExplicit true if the object is meant to be explicitly tagged false
	 *                     otherwise.
	 * @throws IllegalArgumentException if the tagged object cannot be converted.
	 * @return an ASN1NumericString instance, or null.
	 */
	public static Asn1NumericString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1NumericString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1NumericString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1NumericString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	/*
	 * Constructor with optional validation.
	 *
	 * @param string the base string to wrap.
	 * @param validate whether or not to check the string.
	 * @throws IllegalArgumentException if validate is true and the string
	 * contains characters that should not be in a NumericString.
	 */
	internal Asn1NumericString(string @string, bool validate) {
		if (validate && !IsNumericString(@string)) {
			throw new System.ArgumentException("string contains illegal characters");
		}
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(@string);
	}

	internal Asn1NumericString(byte[] contents, bool clone) {
		this.contents = clone ? Arrays.Clone(contents) : contents;
	}

	public override string GetString() {
		return global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
	}

	public override string ToString() {
		return GetString();
	}

	public byte[] GetOctets() {
		return Arrays.Clone(contents);
	}

	internal sealed override bool EncodeConstructed() {
		return false;
	}

	internal sealed override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, contents.Length);
	}

	internal sealed override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.NUMERIC_STRING, contents);
	}

	public sealed override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1NumericString)) {
			return false;
		}
		Asn1NumericString that = (Asn1NumericString)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	/*
	 * Return true if the string can be represented as a NumericString ('0'..'9', ' ')
	 *
	 * @param str string to validate.
	 * @return true if numeric, false otherwise.
	 */
	public static bool IsNumericString(string str) {
		for (int i = str.Length - 1; i >= 0; i--) {
			char ch = str[i];
			if (ch > 0x007f) {
				return false;
			}
			if (('0' <= ch && ch <= '9') || ch == ' ') {
				continue;
			}
			return false;
		}
		return true;
	}

	internal static bool IsNumericString(byte[] contents) {
		for (int i = 0; i < contents.Length; ++i) {
			switch (contents[i]) {
			case 0x20:
			case 0x30:
			case 0x31:
			case 0x32:
			case 0x33:
			case 0x34:
			case 0x35:
			case 0x36:
			case 0x37:
			case 0x38:
			case 0x39:
				break;
			default:
				return false;
			}
		}
		return true;
	}

	internal static Asn1NumericString CreatePrimitive(byte[] contents) {
		// TODO Validation - sort out exception types
		//        if (!isNumericString(contents))
		return new DerNumericString(contents, false);
	}
}
