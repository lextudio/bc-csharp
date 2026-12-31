namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public abstract partial class Asn1GraphicString : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1GraphicString.CreatePrimitive(octetString.Octets);
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1GraphicString), IBerTags.GraphicString);

	/// <summary>Return a GraphicString from the passed in object.</summary>
	/// <param name="obj">an ASN1GraphicString or an object that can be converted into one.</param>
	/// <returns>an ASN1GraphicString instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1GraphicString GetInstance(object obj) {
		if (obj == null || obj is Asn1GraphicString) {
			return (Asn1GraphicString)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1GraphicString) {
				return (Asn1GraphicString)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1GraphicString)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return a GraphicString from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want.</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged,
	///                     false otherwise.
	/// </param>
	/// <returns>an ASN1GraphicString instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the tagged object cannot be converted.</remarks>
	public static Asn1GraphicString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1GraphicString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1GraphicString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1GraphicString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	internal Asn1GraphicString(byte[] contents, bool clone) {
		if (null == contents) {
			throw new System.ArgumentNullException(null, "'contents' cannot be null");
		}
		this.contents = clone ? Arrays.Clone(contents) : contents;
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
		@out.WriteEncodingDL(withTag, IBerTags.GraphicString, contents);
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1GraphicString)) {
			return false;
		}
		Asn1GraphicString that = (Asn1GraphicString)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	public sealed override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	public override string String {
		get {
			return global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
		}
	}

	internal static Asn1GraphicString CreatePrimitive(byte[] contents) {
		return new DerGraphicString(contents, false);
	}
}
