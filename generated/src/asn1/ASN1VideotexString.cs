namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public abstract partial class Asn1VideotexString : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1VideotexString.CreatePrimitive(octetString.Octets);
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1VideotexString), IBerTags.VideotexString);

	/// <summary>return a Videotex String from the passed in object</summary>
	/// <param name="obj">an ASN1VideotexString or an object that can be converted into one.</param>
	/// <returns>an ASN1VideotexString instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1VideotexString GetInstance(object obj) {
		if (obj == null || obj is Asn1VideotexString) {
			return (Asn1VideotexString)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1VideotexString) {
				return (Asn1VideotexString)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1VideotexString)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>return a Videotex String from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged false
	///                     otherwise.
	/// </param>
	/// <returns>an ASN1VideotexString instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the tagged object cannot be converted.</remarks>
	public static Asn1VideotexString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1VideotexString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1VideotexString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1VideotexString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	/// <summary>basic constructor - with bytes.</summary>
	internal Asn1VideotexString(byte[] contents, bool clone) {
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
		@out.WriteEncodingDL(withTag, IBerTags.VideotexString, contents);
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1VideotexString)) {
			return false;
		}
		Asn1VideotexString that = (Asn1VideotexString)other;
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

	internal static Asn1VideotexString CreatePrimitive(byte[] contents) {
		return new DerVideotexString(contents, false);
	}
}
