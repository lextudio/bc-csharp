namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>ASN.1 PrintableString object.</summary>
/// <remarks>
/// <para>
/// X.680 section 37.4 defines PrintableString character codes as ASCII subset of following characters:
/// </para>
/// <list type="bullet">
/// <item><description>Latin capital letters: 'A' .. 'Z'</description></item>
/// <item><description>Latin small letters: 'a' .. 'z'</description></item>
/// <item><description>Digits: '0'..'9'</description></item>
/// <item><description>Space</description></item>
/// <item><description>Apostrophe: '\''</description></item>
/// <item><description>Left parenthesis: '('</description></item>
/// <item><description>Right parenthesis: ')'</description></item>
/// <item><description>Plus sign: '+'</description></item>
/// <item><description>Comma: ','</description></item>
/// <item><description>Hyphen-minus: '-'</description></item>
/// <item><description>Full stop: '.'</description></item>
/// <item><description>Solidus: '/'</description></item>
/// <item><description>Colon: ':'</description></item>
/// <item><description>Equals sign: '='</description></item>
/// <item><description>Question mark: '?'</description></item>
/// </list>
/// <para>
/// Explicit character set escape sequences are not allowed.
/// </para>
/// </remarks>
public abstract partial class Asn1PrintableString : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1PrintableString.CreatePrimitive(octetString.Octets);
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1PrintableString), IBerTags.PrintableString);

	/// <summary>Return a printable string from the passed in object.</summary>
	/// <param name="obj">an ASN1PrintableString or an object that can be converted into one.</param>
	/// <returns>an ASN1PrintableString instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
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

	/// <summary>Return a Printable String from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <returns>an ASN1PrintableString instance, or null.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tagged object cannot
	///               be converted.
	/// </remarks>
	public static Asn1PrintableString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1PrintableString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1PrintableString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1PrintableString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	/// <summary>Constructor with optional validation.</summary>
	/// <param name="string">the base string to wrap.</param>
	/// <param name="validate">whether or not to check the string.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if validate is true and the string
	/// contains characters that should not be in a PrintableString.
	/// </remarks>
	internal Asn1PrintableString(string @string, bool validate) {
		if (validate && !IsPrintableString(@string)) {
			throw new System.ArgumentException("string contains illegal characters");
		}
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(@string);
	}

	internal Asn1PrintableString(byte[] contents, bool clone) {
		this.contents = clone ? Arrays.Clone(contents) : contents;
	}

	public override string String {
		get {
			return global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
		}
	}

	public byte[] Octets {
		get {
			return Arrays.Clone(contents);
		}
	}

	internal sealed override bool EncodeConstructed() {
		return false;
	}

	internal sealed override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, contents.Length);
	}

	internal sealed override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.PrintableString, contents);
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
		return String;
	}

	/// <summary>
	/// return true if the passed in String can be represented without
	/// loss as a PrintableString, false otherwise.
	/// </summary>
	/// <returns>true if in printable set, false otherwise.</returns>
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
