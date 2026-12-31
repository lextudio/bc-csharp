namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>ASN.1 VisibleString object encoding ISO 646 (ASCII) character code points 32 to 126.</summary>
/// <remarks>Explicit character set escape sequences are not allowed.</remarks>
public abstract partial class Asn1VisibleString : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1VisibleString.CreatePrimitive(octetString.Octets);
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1VisibleString), IBerTags.VisibleString);

	/// <summary>Return a Visible String from the passed in object.</summary>
	/// <param name="obj">an ASN1VisibleString or an object that can be converted into one.</param>
	/// <returns>an ASN1VisibleString instance, or null</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1VisibleString GetInstance(object obj) {
		if (obj == null || obj is Asn1VisibleString) {
			return (Asn1VisibleString)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1VisibleString) {
				return (Asn1VisibleString)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1VisibleString)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return a Visible String from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <returns>an ASN1VisibleString instance, or null</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tagged object cannot
	///               be converted.
	/// </remarks>
	public static Asn1VisibleString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1VisibleString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1VisibleString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1VisibleString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	internal Asn1VisibleString(string @string) {
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(@string);
	}

	internal Asn1VisibleString(byte[] contents, bool clone) {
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
		@out.WriteEncodingDL(withTag, IBerTags.VisibleString, contents);
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1VisibleString)) {
			return false;
		}
		Asn1VisibleString that = (Asn1VisibleString)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	public sealed override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	internal static Asn1VisibleString CreatePrimitive(byte[] contents) {
		return new DerVisibleString(contents, false);
	}
}
