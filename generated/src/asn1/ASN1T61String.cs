namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * ASN.1 T61String (also the teletex string), try not to use this if you don't need to. The standard support the encoding for
 * this has been withdrawn.
 */
public abstract partial class Asn1t61String : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1t61String.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1t61String), IBerTags.T61_STRING);

	/*
	 * Return a T61 string from the passed in object.
	 *
	 * @param obj an ASN1T61String or an object that can be converted into one.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 * @return an ASN1T61String instance, or null
	 */
	public static Asn1t61String GetInstance(object obj) {
		if (obj == null || obj is Asn1t61String) {
			return (Asn1t61String)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1t61String) {
				return (Asn1t61String)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1t61String)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/*
	 * Return an T61 String from a tagged object.
	 *
	 * @param taggedObject      the tagged object holding the object we want
	 * @param declaredExplicit true if the object is meant to be explicitly tagged false
	 *                 otherwise.
	 * @throws IllegalArgumentException if the tagged object cannot be converted.
	 * @return an ASN1T61String instance, or null
	 */
	public static Asn1t61String GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1t61String)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1t61String GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1t61String)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	internal Asn1t61String(string @string) {
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(@string);
	}

	internal Asn1t61String(byte[] contents, bool clone) {
		this.contents = clone ? Arrays.Clone(contents) : contents;
	}

	/*
	 * Decode the encoded string and return it, 8 bit encoding assumed.
	 * @return the decoded String
	 */
	public override string GetString() {
		return global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
	}

	public override string ToString() {
		return GetString();
	}

	internal sealed override bool EncodeConstructed() {
		return false;
	}

	internal sealed override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, contents.Length);
	}

	internal sealed override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.T61_STRING, contents);
	}

	/*
	 * Return the encoded string as a byte array.
	 * @return the actual bytes making up the encoded body of the T61 string.
	 */
	public byte[] GetOctets() {
		return Arrays.Clone(contents);
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1t61String)) {
			return false;
		}
		Asn1t61String that = (Asn1t61String)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	public sealed override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	internal static Asn1t61String CreatePrimitive(byte[] contents) {
		return new DerT61String(contents, false);
	}
}
