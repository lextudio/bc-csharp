namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#page-14">RFC 5652</a>:
 * Attribute is a pair of OID (as type identifier) + set of values.
 * <p>
 * <pre>
 * Attribute ::= SEQUENCE {
 *     attrType OBJECT IDENTIFIER,
 *     attrValues SET OF AttributeValue
 * }
 *
 * AttributeValue ::= ANY
 * </pre>
 * <p>
 * General rule on values is that same AttributeValue must not be included
 * multiple times into the set. That is, if the value is a SET OF INTEGERs,
 * then having same value repeated is wrong: (1, 1), but different values is OK: (1, 2).
 * Normally the AttributeValue syntaxes are more complicated than that.
 * <p>
 * General rule of Attribute usage is that the {@link Attributes} containers
 * must not have multiple Attribute:s with same attrType (OID) there.
 */
public partial class Attribute : Asn1Encodable {
	private DerObjectIdentifier attrType;

	private Asn1Set attrValues;

	/*
	 * Return an Attribute object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link Attribute} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with Attribute structure inside
	 * </ul>
	 *
	 * @param o the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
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

	public virtual Asn1Encodable[] GetAttributeValues() {
		return attrValues.ToArray();
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(attrType, attrValues);
	}
}
