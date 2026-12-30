namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * ASN.1 PrintableString object.
 * <p>
 * X.680 section 37.4 defines PrintableString character codes as ASCII subset of following characters:
 * </p>
 * <ul>
 * <li>Latin capital letters: 'A' .. 'Z'</li>
 * <li>Latin small letters: 'a' .. 'z'</li>
 * <li>Digits: '0'..'9'</li>
 * <li>Space</li>
 * <li>Apostrophe: '\''</li>
 * <li>Left parenthesis: '('</li>
 * <li>Right parenthesis: ')'</li>
 * <li>Plus sign: '+'</li>
 * <li>Comma: ','</li>
 * <li>Hyphen-minus: '-'</li>
 * <li>Full stop: '.'</li>
 * <li>Solidus: '/'</li>
 * <li>Colon: ':'</li>
 * <li>Equals sign: '='</li>
 * <li>Question mark: '?'</li>
 * </ul>
 * <p>
 * Explicit character set escape sequences are not allowed.
 * </p>
 */
public abstract partial class Asn1PrintableString : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1PrintableString.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1PrintableString), IBerTags.PRINTABLE_STRING);

	/*
	 * Return a printable string from the passed in object.
	 *
	 * @param obj an ASN1PrintableString or an object that can be converted into one.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 * @return an ASN1PrintableString instance, or null.
	 */
	public static Asn1PrintableString GetInstance(object obj) {
		if (obj == null || obj is Asn1PrintableString) {
			return (Asn1PrintableString)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1PrintableString) {
				return (Asn1PrintableString)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1PrintableString)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/*
	 * Return a Printable String from a tagged object.
	 *
	 * @param taggedObject the tagged object holding the object we want
	 * @param declaredExplicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the tagged object cannot
	 *               be converted.
	 * @return an ASN1PrintableString instance, or null.
	 */
	public static Asn1PrintableString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1PrintableString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1PrintableString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1PrintableString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	/*
	 * Constructor with optional validation.
	 *
	 * @param string the base string to wrap.
	 * @param validate whether or not to check the string.
	 * @throws IllegalArgumentException if validate is true and the string
	 * contains characters that should not be in a PrintableString.
	 */
	internal Asn1PrintableString(string @string, bool validate) {
		if (validate && !IsPrintableString(@string)) {
			throw new System.ArgumentException("string contains illegal characters");
		}
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(@string);
	}

	internal Asn1PrintableString(byte[] contents, bool clone) {
		this.contents = clone ? Arrays.Clone(contents) : contents;
	}

	public override string GetString() {
		return global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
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
		@out.WriteEncodingDL(withTag, IBerTags.PRINTABLE_STRING, contents);
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1PrintableString)) {
			return false;
		}
		Asn1PrintableString that = (Asn1PrintableString)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	public sealed override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	public override string ToString() {
		return GetString();
	}

	/*
	 * return true if the passed in String can be represented without
	 * loss as a PrintableString, false otherwise.
	 *
	 * @return true if in printable set, false otherwise.
	 */
	public static bool IsPrintableString(string str) {
		for (int i = str.Length - 1; i >= 0; i--) {
			char ch = str[i];
			if (ch > 0x007f) {
				return false;
			}
			if ('a' <= ch && ch <= 'z') {
				continue;
			}
			if ('A' <= ch && ch <= 'Z') {
				continue;
			}
			if ('0' <= ch && ch <= '9') {
				continue;
			}
			switch (ch) {
			case ' ':
			case '\'':
			case '(':
			case ')':
			case '+':
			case '-':
			case '.':
			case ':':
			case '=':
			case '?':
			case '/':
			case ',':
				continue;
			}
			return false;
		}
		return true;
	}

	internal static Asn1PrintableString CreatePrimitive(byte[] contents) {
		return new DerPrintableString(contents, false);
	}
}
