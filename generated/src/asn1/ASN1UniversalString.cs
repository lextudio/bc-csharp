namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// ASN.1 UniversalString object - encodes UNICODE (ISO 10646) characters using 32-bit format. In Java we
/// have no way of representing this directly so we rely on byte arrays to carry these.
/// </summary>
public abstract partial class Asn1UniversalString : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1UniversalString.CreatePrimitive(octetString.Octets);
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1UniversalString), IBerTags.UniversalString);

	private static readonly char[] table = new char[] { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F' };

	/// <summary>Return a Universal String from the passed in object.</summary>
	/// <param name="obj">
	/// an ASN1UniversalString or an object that can be converted into
	///            one.
	/// </param>
	/// <returns>an ASN1UniversalString instance, or null</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1UniversalString GetInstance(object obj) {
		if (obj == null || obj is Asn1UniversalString) {
			return (Asn1UniversalString)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1UniversalString) {
				return (Asn1UniversalString)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1UniversalString)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return a Universal String from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged false
	///                 otherwise.
	/// </param>
	/// <returns>a ASN1UniversalString instance, or null</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the tagged object cannot be converted.</remarks>
	public static Asn1UniversalString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1UniversalString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1UniversalString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1UniversalString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	internal Asn1UniversalString(byte[] contents, bool clone) {
		this.contents = clone ? Arrays.Clone(contents) : contents;
	}

	public override string String {
		get {
			int dl = contents.Length;
			StringBuilder buf = new StringBuilder(3 + 2 * (Asn1OutputStream.GetLengthOfDL(dl) + dl));
			buf.Append("#1C");
			EncodeHexDL(buf, dl);
			for (int i = 0; i < dl; ++i) {
				EncodeHexByte(buf, (sbyte)contents[i]);
			}
			return buf.ToString();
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
		@out.WriteEncodingDL(withTag, IBerTags.UniversalString, contents);
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1UniversalString)) {
			return false;
		}
		Asn1UniversalString that = (Asn1UniversalString)other;
		return Arrays.AreEqual(this.contents, that.contents);
	}

	public sealed override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	internal static Asn1UniversalString CreatePrimitive(byte[] contents) {
		return new DerUniversalString(contents, false);
	}

	private static void EncodeHexByte(StringBuilder buf, int i) {
		buf.Append(table[(i >>> 4) & 0xF]);
		buf.Append(table[i & 0xF]);
	}

	private static void EncodeHexDL(StringBuilder buf, int dl) {
		if (dl < 128) {
			EncodeHexByte(buf, dl);
			return;
		}
		byte[] stack = new byte[5];
		int pos = 5;
		do {
			stack[--pos] = (byte)dl;
			dl >>>= 8;
		} while (dl != 0);
		int count = stack.Length - pos;
		stack[--pos] = (byte)(0x80 | count);
		do {
			EncodeHexByte(buf, (sbyte)stack[pos++]);
		} while (pos < stack.Length);
	}
}
