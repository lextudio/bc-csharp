namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#page-14">RFC 5652</see>:
/// Attribute is a pair of OID (as type identifier) + set of values.
/// </summary>
/// <remarks>
/// <para>
/// <code>
/// Attribute ::= SEQUENCE {
///     attrType OBJECT IDENTIFIER,
///     attrValues SET OF AttributeValue
/// }
///
/// AttributeValue ::= ANY
/// </code>
/// </para><para>
/// General rule on values is that same AttributeValue must not be included
/// multiple times into the set. That is, if the value is a SET OF INTEGERs,
/// then having same value repeated is wrong: (1, 1), but different values is OK: (1, 2).
/// Normally the AttributeValue syntaxes are more complicated than that.
/// </para><para>
/// General rule of Attribute usage is that the <see cref="Attributes"/> containers
/// must not have multiple Attribute:s with same attrType (OID) there.</para>
/// </remarks>
public partial class Attribute : Asn1Encodable {
	private DerObjectIdentifier attrType;

	private Asn1Set attrValues;

	/// <summary>Return an Attribute object from the given object.</summary>
	/// <param name="o">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="Attribute"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with Attribute structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static Attribute GetInstance(object o) {
		if (o is Attribute) {
			return (Attribute)o;
		}
		if (o != null) {
			return new Attribute(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private Attribute(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		attrType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		attrValues = Asn1Set.GetInstance(seq.GetObjectAt(1));
	}

	public Attribute(DerObjectIdentifier attrType, Asn1Set attrValues) {
		this.attrType = attrType;
		this.attrValues = attrValues;
	}

	public virtual DerObjectIdentifier AttrType {
		get {
			return attrType;
		}
	}

	public virtual Asn1Set AttrValues {
		get {
			return attrValues;
		}
	}

	public virtual Asn1Encodable[] AttributeValues {
		get {
			return attrValues.ToArray();
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(attrType, attrValues);
	}
}
