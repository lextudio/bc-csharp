namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public abstract partial class Asn1utf8String : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1utf8String.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1utf8String), IBerTags.UTF8_STRING);

	/*
	 * Return a UTF8 string from the passed in object.
	 *
	 * @param obj an ASN1UTF8String or an object that can be converted into one.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 * @return an ASN1UTF8String instance, or null
	 */
	public static Asn1utf8String GetInstance(object obj) {
		if (obj == null || obj is Asn1utf8String) {
			return (Asn1utf8String)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1utf8String) {
				return (Asn1utf8String)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1utf8String)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/*
	 * Return an UTF8 String from a tagged object.
	 *
	 * @param taggedObject the tagged object holding the object we want
	 * @param declaredExplicit true if the object is meant to be explicitly tagged false
	 *                     otherwise.
	 * @throws IllegalArgumentException if the tagged object cannot be converted.
	 * @return a DERUTF8String instance, or null
	 */
	public static Asn1utf8String GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1utf8String)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1utf8String GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1utf8String)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	internal Asn1utf8String(string @string) : this(global::Org.BouncyCastle.Utilities.Strings.ToUtf8ByteArray(@string), false) {
	}

	internal Asn1utf8String(byte[] contents, bool clone) {
		this.contents = clone ? Arrays.Clone(contents) : contents;
	}

	public override string GetString() {
		return global::Org.BouncyCastle.Utilities.Strings.FromUtf8ByteArray(contents);
	}

	// TODO Not sure this is useful unless all ASN.1 types have a meaningful one
	public override string ToString() {
		return GetString();
	}

	public sealed override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1utf8String)) {
			return false;
		}
		Asn1utf8String that = (Asn1utf8String)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	internal sealed override bool EncodeConstructed() {
		return false;
	}

	internal sealed override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, contents.Length);
	}

	internal sealed override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.UTF8_STRING, contents);
	}

	internal static Asn1utf8String CreatePrimitive(byte[] contents) {
		return new DerUtf8String(contents, false);
	}
}
