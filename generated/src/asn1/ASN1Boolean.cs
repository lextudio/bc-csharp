namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/// <summary>Public facade of ASN.1 Boolean data.</summary>
/// <remarks>
/// <para>
/// Use following to place a new instance of ASN.1 Boolean in your data:
/// </para><list type="bullet">
/// <item><description> ASN1Boolean.TRUE literal</description></item>
/// <item><description> ASN1Boolean.FALSE literal</description></item>
/// <item><description> <see cref="DerBoolean.GetInstance">ASN1Boolean.getInstance(boolean)</see></description></item>
/// <item><description> <see cref="DerBoolean.GetInstance">ASN1Boolean.getInstance(int)</see></description></item>
/// </list>
/// </remarks>
public partial class DerBoolean : Asn1Object {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return DerBoolean.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(DerBoolean), IBerTags.Boolean);

	private const byte FALSE_VALUE = 0x00;

	private const byte TRUE_VALUE = unchecked((byte)(0xFF));

	public static readonly DerBoolean False = new DerBoolean(FALSE_VALUE);

	public static readonly DerBoolean True = new DerBoolean(TRUE_VALUE);

	public static DerBoolean FromContents(byte contents) {
		return CreatePrimitive(contents);
	}

	public static DerBoolean FromContents(byte[] contents) {
		if (contents == null) {
			throw new System.ArgumentNullException(null, "'contents' cannot be null");
		}
		return CreatePrimitive(contents);
	}

	/// <summary>Return a boolean from the passed in object.</summary>
	/// <param name="obj">an ASN1Boolean or an object that can be converted into one.</param>
	/// <returns>an ASN1Boolean instance.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static DerBoolean GetInstance(object obj) {
		if (obj == null || obj is DerBoolean) {
			return (DerBoolean)obj;
		}
		if (obj is byte[]) {
			byte[] enc = (byte[])obj;
			try {
				return (DerBoolean)TYPE.FromByteArray(enc);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct boolean from byte[]", e);
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return an ASN1Boolean from the passed in boolean.</summary>
	/// <param name="value">true or false depending on the ASN1Boolean wanted.</param>
	/// <returns>an ASN1Boolean instance.</returns>
	public static DerBoolean GetInstance(bool value) {
		return value ? True : False;
	}

	/// <summary>Return an ASN1Boolean from the passed in value.</summary>
	/// <param name="value">non-zero (true) or zero (false) depending on the ASN1Boolean wanted.</param>
	/// <returns>an ASN1Boolean instance.</returns>
	public static DerBoolean GetInstance(int value) {
		return value != 0 ? True : False;
	}

	/// <summary>Return a Boolean from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <returns>an ASN1Boolean instance.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tagged object cannot
	///               be converted.
	/// </remarks>
	public static DerBoolean GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (DerBoolean)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static DerBoolean GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (DerBoolean)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	private readonly byte contents;

	private DerBoolean(byte contents) {
		this.contents = contents;
	}

	public virtual bool IsFalse {
		get {
			return contents == FALSE_VALUE;
		}
	}

	public virtual bool IsTrue {
		get {
			return contents != FALSE_VALUE;
		}
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, 1);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.Boolean, contents);
	}

	public override bool Asn1Equals(Asn1Object other) {
		if (!(other is DerBoolean)) {
			return false;
		}
		DerBoolean that = (DerBoolean)other;
		return this.IsTrue == that.IsTrue;
	}

	public override int GetHashCode() {
		return IsTrue ? 1 : 0;
	}

	internal override Asn1Object ToDERObject() {
		return IsTrue ? True : False;
	}

	public override string ToString() {
		return IsTrue ? "TRUE" : "FALSE";
	}

	private static void CheckContentsLength(int contentsLength) {
		if (contentsLength != 1) {
			throw new System.ArgumentException("BOOLEAN value should have 1 byte in it");
		}
	}

	internal static DerBoolean CreatePrimitive(DefiniteLengthInputStream defIn) {
		CheckContentsLength(defIn.Remaining);
		return CreatePrimitive((byte)defIn.Read());
	}

	private static DerBoolean CreatePrimitive(byte[] contents) {
		CheckContentsLength(contents.Length);
		return CreatePrimitive(contents[0]);
	}

	private static DerBoolean CreatePrimitive(byte b) {
		return b == FALSE_VALUE ? False : b == TRUE_VALUE ? True : new DerBoolean(b);
	}
}
