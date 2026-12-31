namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>ASN.1 GENERAL-STRING data type.</summary>
/// <remarks>
/// This is an 8-bit encoded ISO 646 (ASCII) character set
/// with optional escapes to other character sets.
/// </remarks>
public abstract partial class Asn1GeneralString : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1GeneralString.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1GeneralString), IBerTags.GeneralString);

	/// <summary>Return a GeneralString from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <returns>an ASN1GeneralString instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1GeneralString GetInstance(object obj) {
		if (obj == null || obj is Asn1GeneralString) {
			return (Asn1GeneralString)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1GeneralString) {
				return (Asn1GeneralString)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1GeneralString)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return a GeneralString from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged false
	///                 otherwise.
	/// </param>
	/// <returns>an ASN1GeneralString instance.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the tagged object cannot be converted.</remarks>
	public static Asn1GeneralString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1GeneralString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1GeneralString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1GeneralString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	internal Asn1GeneralString(string @string) {
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(@string);
	}

	internal Asn1GeneralString(byte[] contents, bool clone) {
		this.contents = clone ? Arrays.Clone(contents) : contents;
	}

	/// <summary>Return a Java String representation of our contained String.</summary>
	/// <value>a Java String representing our contents.</value>
	public override string String {
		get {
			return global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
		}
	}

	public override string ToString() {
		return String;
	}

	/// <summary>Return a byte array representation of our contained String.</summary>
	/// <returns>a byte array representing our contents.</returns>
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
		@out.WriteEncodingDL(withTag, IBerTags.GeneralString, contents);
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1GeneralString)) {
			return false;
		}
		Asn1GeneralString that = (Asn1GeneralString)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	public sealed override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	internal static Asn1GeneralString CreatePrimitive(byte[] contents) {
		return new DerGeneralString(contents, false);
	}
}
