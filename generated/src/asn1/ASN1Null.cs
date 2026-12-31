namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/// <summary>A NULL object - use DERNull.INSTANCE for populating structures.</summary>
public abstract partial class Asn1Null : Asn1Object {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1Null.CreatePrimitive(octetString.OctetsLength);
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1Null), IBerTags.NULL);

	/// <summary>Return an instance of ASN.1 NULL from the passed in object.</summary>
	/// <param name="o">object to be converted.</param>
	/// <returns>an instance of ASN1Null, or null.</returns>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="Asn1Null"/> object
	/// </description></item><item><description> a byte[] containing ASN.1 NULL object
	/// </description></item></list>
	/// <para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static Asn1Null GetInstance(object o) {
		if (o is Asn1Null) {
			return (Asn1Null)o;
		}
		if (o != null) {
			try {
				return (Asn1Null)TYPE.FromByteArray((byte[])o);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct NULL from byte[]", e);
			}
		}
		return null;
	}

	public static Asn1Null GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1Null)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1Null GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1Null)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal Asn1Null() {
	}

	public override int GetHashCode() {
		return -1;
	}

	public override bool Asn1Equals(Asn1Object o) {
		if (!(o is Asn1Null)) {
			return false;
		}
		return true;
	}

	public override string ToString() {
		return "NULL";
	}

	private static void CheckContentsLength(int contentsLength) {
		if (0 != contentsLength) {
			throw new System.InvalidOperationException("malformed NULL encoding encountered");
		}
	}

	internal static Asn1Null CreatePrimitive(DefiniteLengthInputStream defIn) {
		return CreatePrimitive(defIn.Remaining);
	}

	private static Asn1Null CreatePrimitive(int contentsLength) {
		CheckContentsLength(contentsLength);
		return DerNull.Instance;
	}
}
