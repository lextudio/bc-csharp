namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DLSet = Org.BouncyCastle.Asn1.DLSet;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652">RFC 5652</see> defines
/// 5 "SET OF Attribute" entities with 5 different names.
/// This is common implementation for them all:
/// </summary>
/// <remarks>
/// <code>
///   SignedAttributes      ::= SET SIZE (1..MAX) OF Attribute
///   UnsignedAttributes    ::= SET SIZE (1..MAX) OF Attribute
///   UnprotectedAttributes ::= SET SIZE (1..MAX) OF Attribute
///   AuthAttributes        ::= SET SIZE (1..MAX) OF Attribute
///   UnauthAttributes      ::= SET SIZE (1..MAX) OF Attribute
///
/// Attributes ::=
///   SET SIZE(1..MAX) OF Attribute
/// </code>
/// </remarks>
public partial class Attributes : Asn1Encodable {
	/// <summary>Return an Attribute set object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="Attributes"/> object
	/// </description></item><item><description> <see cref="Asn1Set.GetInstance">ASN1Set</see> input formats with Attributes structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static Attributes GetInstance(object obj) {
		if (obj is Attributes) {
			return (Attributes)obj;
		}
		else if (obj != null) {
			return new Attributes(Asn1Set.GetInstance(obj));
		}
		return null;
	}

	public static Attributes GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new Attributes(Asn1Set.GetInstance(taggedObject, declaredExplicit));
	}

	public static Attributes GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new Attributes(Asn1Set.GetTagged(taggedObject, declaredExplicit));
	}

	private Asn1Set attributes;

	private Attributes(Asn1Set set) {
		attributes = set;
	}

	public Attributes(Asn1EncodableVector v) {
		attributes = new DLSet(v);
	}

	public virtual Attribute[] GetAttributes() {
		Attribute[] rv = new Attribute[attributes.Count];
		for (int i = 0; i != rv.Length; i++) {
			rv[i] = Attribute.GetInstance(attributes.GetObjectAt(i));
		}
		return rv;
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		return attributes;
	}
}
