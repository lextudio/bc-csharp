namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// NumericString object - this is an ascii string of characters {0,1,2,3,4,5,6,7,8,9, }.
/// ASN.1 NUMERIC-STRING object.
/// </summary>
/// <remarks>
/// <para>
/// This is an ASCII string of characters {0,1,2,3,4,5,6,7,8,9} + space.
/// </para><para>
/// See X.680 section 37.2.
/// </para><para>
/// Explicit character set escape sequences are not allowed.</para>
/// </remarks>
public abstract partial class Asn1NumericString : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1NumericString.CreatePrimitive(octetString.Octets);
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1NumericString), IBerTags.NumericString);

	/// <summary>Return a Numeric string from the passed in object</summary>
	/// <param name="obj">an ASN1NumericString or an object that can be converted into one.</param>
	/// <returns>an ASN1NumericString instance, or null</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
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

	/// <summary>Return an Numeric String from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged false
	///                     otherwise.
	/// </param>
	/// <returns>an ASN1NumericString instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the tagged object cannot be converted.</remarks>
	public static Asn1NumericString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1NumericString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1NumericString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1NumericString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	/// <summary>Constructor with optional validation.</summary>
	/// <param name="string">the base string to wrap.</param>
	/// <param name="validate">whether or not to check the string.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if validate is true and the string
	/// contains characters that should not be in a NumericString.
	/// </remarks>
	internal Asn1NumericString(string @string, bool validate) {
		if (validate && !IsNumericString(@string)) {
			throw new System.ArgumentException("string contains illegal characters");
		}
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(@string);
	}

	internal Asn1NumericString(byte[] contents, bool clone) {
		this.contents = clone ? Arrays.Clone(contents) : contents;
	}

	public override string String {
		get {
			return global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
		}
	}

	public override string ToString() {
		return String;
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
		@out.WriteEncodingDL(withTag, IBerTags.NumericString, contents);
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

	/// <summary>Return true if the string can be represented as a NumericString ('0'..'9', ' ')</summary>
	/// <param name="str">string to validate.</param>
	/// <returns>true if numeric, false otherwise.</returns>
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
