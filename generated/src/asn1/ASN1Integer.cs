namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Properties = Org.BouncyCastle.Utilities.Properties;

/// <summary>Class representing the ASN.1 INTEGER type.</summary>
public partial class DerInteger : Asn1Object {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return DerInteger.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE;

	private static readonly DerInteger[] SMALL_CONSTANTS;

	public static readonly DerInteger Zero;

	public static readonly DerInteger One;

	public static readonly DerInteger Two;

	public static readonly DerInteger Three;

	public static readonly DerInteger Four;

	public static readonly DerInteger Five;

	internal const int SIGN_EXT_SIGNED = unchecked((int)0xFFFFFFFF);

	internal const int SIGN_EXT_UNSIGNED = 0xFF;

	private readonly byte[] bytes;

	private readonly int start;

	/// <summary>Return an integer from the passed in object.</summary>
	/// <param name="obj">an ASN1Integer or an object that can be converted into one.</param>
	/// <returns>an ASN1Integer instance.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static DerInteger GetInstance(object obj) {
		if (obj == null || obj is DerInteger) {
			return (DerInteger)obj;
		}
		if (obj is byte[]) {
			try {
				return (DerInteger)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return an Integer from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly
	///                 tagged false otherwise.
	/// </param>
	/// <returns>an ASN1Integer instance.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tagged object cannot
	/// be converted.
	/// </remarks>
	public static DerInteger GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (DerInteger)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static DerInteger GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (DerInteger)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	public static DerInteger ValueOf(int value) {
		if (value >= 0L && value < SMALL_CONSTANTS.Length) {
			return SMALL_CONSTANTS[value];
		}
		return new DerInteger(value);
	}

	public static DerInteger ValueOf(long value) {
		if (value >= 0L && value < SMALL_CONSTANTS.Length) {
			return SMALL_CONSTANTS[(int)value];
		}
		return new DerInteger(value);
	}

	/// <summary>Construct an INTEGER from the passed in int value.</summary>
	/// <param name="value">the int representing the value desired.</param>
	public DerInteger(int value) {
		this.bytes = BigInteger.ValueOf(value).ToByteArray();
		this.start = 0;
	}

	/// <summary>Construct an INTEGER from the passed in long value.</summary>
	/// <param name="value">the long representing the value desired.</param>
	public DerInteger(long value) {
		this.bytes = BigInteger.ValueOf(value).ToByteArray();
		this.start = 0;
	}

	/// <summary>Construct an INTEGER from the passed in BigInteger value.</summary>
	/// <param name="value">the BigInteger representing the value desired.</param>
	public DerInteger(BigInteger value) {
		this.bytes = value.ToByteArray();
		this.start = 0;
	}

	/// <summary>Construct an INTEGER from the passed in byte array.</summary>
	/// <param name="bytes">the byte array representing a 2's complement encoding of a BigInteger.</param>
	/// <remarks>
	/// <para>
	/// NB: Strict Validation applied by default.
	/// </para>
	/// <para>
	/// It has turned out that there are still a few applications that struggle with
	/// the ASN.1 BER encoding rules for an INTEGER as described in:
	///
	/// https://www.itu.int/ITU-T/studygroups/com17/languages/X.690-0207.pdf
	/// Section 8.3.2.
	/// </para>
	/// <para>
	/// Users can set the 'org.bouncycastle.asn1.allow_unsafe_integer' to 'true'
	/// and a looser validation will be applied. Users must recognise that this is
	/// not ideal and may pave the way for an exploit based around a faulty encoding
	/// in the future.
	/// </para>
	/// </remarks>
	public DerInteger(byte[] bytes) : this(bytes, true) {
	}

	internal DerInteger(byte[] bytes, bool clone) {
		if (IsMalformed(bytes)) {
			throw new System.ArgumentException("malformed integer");
		}
		this.bytes = clone ? Arrays.Clone(bytes) : bytes;
		this.start = SignBytesToSkip(bytes);
	}

	/// <summary>
	/// Force the ASN.1 INTEGER encoding to be interpreted as unsigned; in some cases positive values get
	/// crammed into a space that's not quite big enough...)
	/// </summary>
	/// <returns>the BigInteger that results from treating this ASN.1 INTEGER as unsigned.</returns>
	public virtual BigInteger PositiveValue {
		get {
			return new BigInteger(1, bytes);
		}
	}

	public virtual BigInteger Value {
		get {
			return new BigInteger(bytes);
		}
	}

	public virtual bool HasValue(int x) {
		return (bytes.Length - start) <= 4 && IntValue(bytes, start, SIGN_EXT_SIGNED) == x;
	}

	public virtual bool HasValue(long x) {
		return (bytes.Length - start) <= 8 && LongValue(bytes, start, SIGN_EXT_SIGNED) == x;
	}

	public virtual bool HasValue(BigInteger x) {
		return null != x && IntValue(bytes, start, SIGN_EXT_SIGNED) == x.IntValue() && Value.Equals(x);
	}

	/// <summary>
	/// Force the ASN.1 INTEGER encoding to be interpreted as unsigned; in some cases positive values get
	/// crammed into a space that's not quite big enough...)
	/// </summary>
	/// <returns>the int that results from treating this ASN.1 INTEGER as unsigned.</returns>
	public virtual int IntPositiveValueExact {
		get {
			int count = bytes.Length - start;
			if (count > 4 || (count == 4 && IsNegative)) {
				throw new System.ArithmeticException("ASN.1 Integer out of positive int range");
			}
			return IntValue(bytes, start, SIGN_EXT_UNSIGNED);
		}
	}

	public virtual int IntValueExact {
		get {
			int count = bytes.Length - start;
			if (count > 4) {
				throw new System.ArithmeticException("ASN.1 Integer out of int range");
			}
			return IntValue(bytes, start, SIGN_EXT_SIGNED);
		}
	}

	public virtual long LongValueExact {
		get {
			int count = bytes.Length - start;
			if (count > 8) {
				throw new System.ArithmeticException("ASN.1 Integer out of long range");
			}
			return LongValue(bytes, start, SIGN_EXT_SIGNED);
		}
	}

	public virtual bool IsNegative {
		get {
			return (bytes[start] & 0x80) != 0;
		}
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, bytes.Length);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.Integer, bytes);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(bytes);
	}

	public override bool Asn1Equals(Asn1Object o) {
		if (!(o is DerInteger)) {
			return false;
		}
		DerInteger other = (DerInteger)o;
		return Arrays.AreEqual(this.bytes, other.bytes);
	}

	public override string ToString() {
		return Value.ToString();
	}

	internal static DerInteger CreatePrimitive(byte[] contents) {
		if (contents.Length == 1) {
			int value = contents[0] & 0xFF;
			if (value < SMALL_CONSTANTS.Length) {
				return SMALL_CONSTANTS[value];
			}
		}
		return new DerInteger(contents, false);
	}

	internal static DerInteger CreatePrimitive(DefiniteLengthInputStream defIn) {
		if (defIn.Remaining == 1) {
			int value = defIn.Read();
			if (value < SMALL_CONSTANTS.Length) {
				return SMALL_CONSTANTS[value];
			}
			return new DerInteger(new byte[] { (byte)value }, false);
		}
		return new DerInteger(defIn.ToByteArray(), false);
	}

	internal static int IntValue(byte[] bytes, int start, int signExt) {
		int length = bytes.Length;
		int pos = JavaMath.Max(start, length - 4);
		int val = (sbyte)bytes[pos] & signExt;
		while (++pos < length) {
			val = (val << 8) | (bytes[pos] & SIGN_EXT_UNSIGNED);
		}
		return val;
	}

	internal static long LongValue(byte[] bytes, int start, int signExt) {
		int length = bytes.Length;
		int pos = JavaMath.Max(start, length - 8);
		long val = (sbyte)bytes[pos] & signExt;
		while (++pos < length) {
			val = (val << 8) | (bytes[pos] & SIGN_EXT_UNSIGNED);
		}
		return val;
	}

	/// <summary>Apply the correct validation for an INTEGER primitive following the BER rules.</summary>
	/// <param name="bytes">The raw encoding of the integer.</param>
	/// <returns>true if the (in)put fails this validation.</returns>
	internal static bool IsMalformed(byte[] bytes) {
		switch (bytes.Length) {
		case 0:
			return true;
		case 1:
			return false;
		default:
			return (sbyte)bytes[0] == ((sbyte)bytes[1] >> 7) && !Properties.IsOverrideSet("org.bouncycastle.asn1.allow_unsafe_integer");
		}
	}

	internal static int SignBytesToSkip(byte[] bytes) {
		int pos = 0;
		int last = bytes.Length - 1;
		while (pos < last && (sbyte)bytes[pos] == ((sbyte)bytes[pos + 1] >> 7)) {
			++pos;
		}
		return pos;
	}

	static DerInteger() {
		TYPE = new Asn1UniversalType_1(typeof(DerInteger), IBerTags.Integer);
		SMALL_CONSTANTS = new DerInteger[64];
		{
			for (int i = 0; i < SMALL_CONSTANTS.Length; ++i) {
				SMALL_CONSTANTS[i] = new DerInteger(i);
			}
			Zero = SMALL_CONSTANTS[0];
			One = SMALL_CONSTANTS[1];
			Two = SMALL_CONSTANTS[2];
			Three = SMALL_CONSTANTS[3];
			Four = SMALL_CONSTANTS[4];
			Five = SMALL_CONSTANTS[5];
		}
	}
}
