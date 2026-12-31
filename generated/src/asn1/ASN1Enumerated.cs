namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>Class representing the ASN.1 ENUMERATED type.</summary>
public partial class DerEnumerated : Asn1Object {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return DerEnumerated.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE;

	private static readonly DerEnumerated[] SMALL_CONSTANTS;

	/// <summary>return an enumerated from the passed in object</summary>
	/// <param name="obj">an ASN1Enumerated or an object that can be converted into one.</param>
	/// <returns>an ASN1Enumerated instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static DerEnumerated GetInstance(object obj) {
		if (obj == null || obj is DerEnumerated) {
			return (DerEnumerated)obj;
		}
		if (obj is byte[]) {
			try {
				return (DerEnumerated)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>return an Enumerated from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <returns>an ASN1Enumerated instance, or null.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tagged object cannot
	///               be converted.
	/// </remarks>
	public static DerEnumerated GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (DerEnumerated)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static DerEnumerated GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (DerEnumerated)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	public static DerEnumerated ValueOf(int value) {
		if (value >= 0 && value < SMALL_CONSTANTS.Length) {
			return SMALL_CONSTANTS[value];
		}
		return new DerEnumerated(value);
	}

	public static DerEnumerated ValueOf(long value) {
		if (value >= 0L && value < SMALL_CONSTANTS.Length) {
			return SMALL_CONSTANTS[(int)value];
		}
		return new DerEnumerated(BigInteger.ValueOf(value));
	}

	private readonly byte[] contents;

	private readonly int start;

	/// <summary>Constructor from int.</summary>
	/// <param name="value">the value of this enumerated.</param>
	public DerEnumerated(int value) {
		this.contents = BigInteger.ValueOf(value).ToByteArray();
		this.start = 0;
	}

	/// <summary>Constructor from BigInteger</summary>
	/// <param name="value">the value of this enumerated.</param>
	public DerEnumerated(BigInteger value) {
		this.contents = value.ToByteArray();
		this.start = 0;
	}

	/// <summary>Constructor from encoded BigInteger.</summary>
	/// <param name="contents">the value of this enumerated as an encoded BigInteger (signed).</param>
	public DerEnumerated(byte[] contents) : this(contents, true) {
	}

	internal DerEnumerated(byte[] contents, bool clone) {
		if (DerInteger.IsMalformed(contents)) {
			throw new System.ArgumentException("malformed enumerated");
		}
		this.contents = clone ? Arrays.Clone(contents) : contents;
		this.start = DerInteger.SignBytesToSkip(contents);
	}

	public virtual BigInteger Value {
		get {
			return new BigInteger(contents);
		}
	}

	public virtual bool HasValue(int x) {
		return (contents.Length - start) <= 4 && DerInteger.IntValue(contents, start, DerInteger.SIGN_EXT_SIGNED) == x;
	}

	public virtual bool HasValue(BigInteger x) {
		return null != x && DerInteger.IntValue(contents, start, DerInteger.SIGN_EXT_SIGNED) == x.IntValue() && Value.Equals(x);
	}

	public virtual int IntValueExact {
		get {
			int count = contents.Length - start;
			if (count > 4) {
				throw new System.ArithmeticException("ASN.1 Enumerated out of int range");
			}
			return DerInteger.IntValue(contents, start, DerInteger.SIGN_EXT_SIGNED);
		}
	}

	public virtual long LongValueExact {
		get {
			int count = contents.Length - start;
			if (count > 8) {
				throw new System.ArithmeticException("ASN.1 Enumerated out of long range");
			}
			return DerInteger.LongValue(contents, start, DerInteger.SIGN_EXT_SIGNED);
		}
	}

	public virtual bool IsNegative {
		get {
			return (contents[start] & 0x80) != 0;
		}
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, contents.Length);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.Enumerated, contents);
	}

	public override bool Asn1Equals(Asn1Object o) {
		if (!(o is DerEnumerated)) {
			return false;
		}
		DerEnumerated other = (DerEnumerated)o;
		return Arrays.AreEqual(this.contents, other.contents);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	private static DerEnumerated CreatePrimitive(byte[] contents) {
		if (contents.Length == 1) {
			int value = contents[0] & 0xFF;
			if (value < SMALL_CONSTANTS.Length) {
				return SMALL_CONSTANTS[value];
			}
		}
		return new DerEnumerated(contents, false);
	}

	internal static DerEnumerated CreatePrimitive(DefiniteLengthInputStream defIn) {
		if (defIn.Remaining == 1) {
			int value = defIn.Read();
			if (value < SMALL_CONSTANTS.Length) {
				return SMALL_CONSTANTS[value];
			}
			return new DerEnumerated(new byte[] { (byte)value }, false);
		}
		return new DerEnumerated(defIn.ToByteArray(), false);
	}

	static DerEnumerated() {
		TYPE = new Asn1UniversalType_1(typeof(DerEnumerated), IBerTags.Enumerated);
		SMALL_CONSTANTS = new DerEnumerated[16];
		{
			for (int i = 0; i < SMALL_CONSTANTS.Length; ++i) {
				SMALL_CONSTANTS[i] = new DerEnumerated(i);
			}
		}
	}
}
