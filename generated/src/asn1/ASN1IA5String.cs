namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>ASN.1 IA5String object - this is a ISO 646 (ASCII) string encoding code points 0 to 127.</summary>
/// <remarks>Explicit character set escape sequences are not allowed.</remarks>
public abstract partial class Asn1ia5String : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1ia5String.CreatePrimitive(octetString.Octets);
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1ia5String), IBerTags.Ia5String);

	/// <summary>Return an IA5 string from the passed in object</summary>
	/// <param name="obj">an ASN1IA5String or an object that can be converted into one.</param>
	/// <returns>a ASN1IA5String instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1ia5String GetInstance(object obj) {
		if (obj == null || obj is Asn1ia5String) {
			return (Asn1ia5String)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1ia5String) {
				return (Asn1ia5String)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1ia5String)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return an IA5 String from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <returns>an ASN1IA5String instance, or null.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tagged object cannot
	///               be converted.
	/// </remarks>
	public static Asn1ia5String GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1ia5String)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1ia5String GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1ia5String)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	internal Asn1ia5String(string @string, bool validate) {
		if (@string == null) {
			throw new System.ArgumentNullException(null, "'string' cannot be null");
		}
		if (validate && !IsIA5String(@string)) {
			throw new System.ArgumentException("'string' contains illegal characters");
		}
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(@string);
	}

	internal Asn1ia5String(byte[] contents, bool clone) {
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
		@out.WriteEncodingDL(withTag, IBerTags.Ia5String, contents);
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1ia5String)) {
			return false;
		}
		Asn1ia5String that = (Asn1ia5String)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	public sealed override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	/// <summary>
	/// return true if the passed in String can be represented without
	/// loss as an IA5String, false otherwise.
	/// </summary>
	/// <param name="str">the string to check.</param>
	/// <returns>true if character set in IA5String set, false otherwise.</returns>
	public static bool IsIA5String(string str) {
		for (int i = str.Length - 1; i >= 0; i--) {
			char ch = str[i];
			if (ch > 0x007f) {
				return false;
			}
		}
		return true;
	}

	internal static Asn1ia5String CreatePrimitive(byte[] contents) {
		return new DerIA5String(contents, false);
	}
}
