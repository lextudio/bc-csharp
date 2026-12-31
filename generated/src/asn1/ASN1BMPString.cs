namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// ASN.1 BMPString object encodes BMP (Basic Multilingual Plane) subset
/// (aka UCS-2) of UNICODE (ISO 10646) characters in codepoints 0 to 65535.
/// </summary>
/// <remarks>
/// At ISO-10646:2011 the term "BMP" has been withdrawn, and replaced by
/// term "UCS-2".
/// </remarks>
public abstract partial class Asn1bmpString : DerStringBase, IAsn1String {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1bmpString.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1bmpString), IBerTags.BmpString);

	/// <summary>Return a BMP String from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <returns>an ASN1BMPString instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1bmpString GetInstance(object obj) {
		if (obj == null || obj is Asn1bmpString) {
			return (Asn1bmpString)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1bmpString) {
				return (Asn1bmpString)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1bmpString)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return a BMP String from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged false
	///                 otherwise.
	/// </param>
	/// <returns>an ASN1BMPString instance.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the tagged object cannot be converted.</remarks>
	public static Asn1bmpString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1bmpString)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1bmpString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1bmpString)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly char[] @string;

	internal Asn1bmpString(string @string) {
		if (@string == null) {
			throw new System.ArgumentNullException(null, "'string' cannot be null");
		}
		this.@string = @string.ToCharArray();
	}

	internal Asn1bmpString(byte[] @string) {
		if (@string == null) {
			throw new System.ArgumentNullException(null, "'string' cannot be null");
		}
		int byteLen = @string.Length;
		if (0 != (byteLen & 1)) {
			throw new System.ArgumentException("malformed BMPString encoding encountered");
		}
		int charLen = byteLen / 2;
		char[] cs = new char[charLen];
		for (int i = 0; i != charLen; i++) {
			cs[i] = (char)(((sbyte)@string[2 * i] << 8) | (@string[2 * i + 1] & 0xff));
		}
		this.@string = cs;
	}

	internal Asn1bmpString(char[] @string) {
		if (@string == null) {
			throw new System.ArgumentNullException(null, "'string' cannot be null");
		}
		this.@string = @string;
	}

	public override string String {
		get {
			return Strings.New(@string);
		}
	}

	public override string ToString() {
		return String;
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1bmpString)) {
			return false;
		}
		Asn1bmpString that = (Asn1bmpString)other;
		return Arrays.AreEqual(this.@string, that.@string);
	}

	public sealed override int GetHashCode() {
		return Arrays.HashCode(@string);
	}

	internal sealed override bool EncodeConstructed() {
		return false;
	}

	internal sealed override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, @string.Length * 2);
	}

	internal sealed override void Encode(Asn1OutputStream @out, bool withTag) {
		int count = @string.Length;
		@out.WriteIdentifier(withTag, IBerTags.BmpString);
		@out.WriteDL(count * 2);
		byte[] buf = new byte[8];
		int i = 0;
		int limit = count & -4;
		while (i < limit) {
			char c0 = @string[i];
			char c1 = @string[i + 1];
			char c2 = @string[i + 2];
			char c3 = @string[i + 3];
			i += 4;
			buf[0] = (byte)(c0 >> 8);
			buf[1] = (byte)c0;
			buf[2] = (byte)(c1 >> 8);
			buf[3] = (byte)c1;
			buf[4] = (byte)(c2 >> 8);
			buf[5] = (byte)c2;
			buf[6] = (byte)(c3 >> 8);
			buf[7] = (byte)c3;
			@out.Write(buf, 0, 8);
		}
		if (i < count) {
			int bufPos = 0;
			do {
				char c0 = @string[i];
				i += 1;
				buf[bufPos++] = (byte)(c0 >> 8);
				buf[bufPos++] = (byte)c0;
			} while (i < count);
			@out.Write(buf, 0, bufPos);
		}
	}

	internal static Asn1bmpString CreatePrimitive(DefiniteLengthInputStream defIn) {
		if (0 != (defIn.Remaining & 1)) {
			throw new System.IO.IOException("malformed BMPString encoding encountered");
		}
		// NOTE: read through toByteArray, which grows its buffer as bytes actually arrive. Sizing
		// a char[] from getRemaining() up front - the only primitive still doing so - let a short
		// crafted header drive an allocation of up to 1GB before any of the content was read.
		return new DerBmpString(defIn.ToByteArray());
	}

	private static Asn1bmpString CreatePrimitive(byte[] contents) {
		return new DerBmpString(contents);
	}
}
