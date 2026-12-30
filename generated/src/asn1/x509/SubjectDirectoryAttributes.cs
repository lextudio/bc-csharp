namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * This extension may contain further X.500 attributes of the subject. See also
 * RFC 3039.
 *
 * <pre>
 *     SubjectDirectoryAttributes ::= Attributes
 *     Attributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
 *     Attribute ::= SEQUENCE
 *     {
 *       type AttributeType
 *       values SET OF AttributeValue
 *     }
 *
 *     AttributeType ::= OBJECT IDENTIFIER
 *     AttributeValue ::= ANY DEFINED BY AttributeType
 * </pre>
 *
 * @see org.bouncycastle.asn1.x500.style.BCStyle for AttributeType ObjectIdentifiers.
 */
public partial class SubjectDirectoryAttributes : Asn1Encodable {
	private Vector<object> attributes = new Vector<object>();

	public static SubjectDirectoryAttributes GetInstance(object obj) {
		if (obj is SubjectDirectoryAttributes) {
			return (SubjectDirectoryAttributes)obj;
		}
		if (obj != null) {
			return new SubjectDirectoryAttributes(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/*
	 * Constructor from ASN1Sequence.
	 *
	 * The sequence is of type SubjectDirectoryAttributes:
	 *
	 * <pre>
	 *      SubjectDirectoryAttributes ::= Attributes
	 *      Attributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
	 *      Attribute ::= SEQUENCE
	 *      {
	 *        type AttributeType
	 *        values SET OF AttributeValue
	 *      }
	 *
	 *      AttributeType ::= OBJECT IDENTIFIER
	 *      AttributeValue ::= ANY DEFINED BY AttributeType
	 * </pre>
	 *
	 * @param seq
	 *            The ASN.1 sequence.
	 */
	private SubjectDirectoryAttributes(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("Minimum sequence size is 1");
		}
		Enumeration<object> e = seq.GetObjects();
		while (e.HasMoreElements()) {
			Asn1Sequence s = Asn1Sequence.GetInstance(e.NextElement());
			attributes.AddElement(AttributeX509.GetInstance(s));
		}
	}

	/*
	 * Constructor from a vector of attributes.
	 *
	 * The vector consists of attributes of type {@link Attribute Attribute}
	 *
	 * @param attributes
	 *            The attributes.
	 *
	 */
	public SubjectDirectoryAttributes(System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.AttributeX509> attributes) {
		Vector<object> attributes_ = Org.BouncyCastle.Sharpen.NetCollections.From(attributes, (Vector<object>)null);
		Enumeration<object> e = attributes_.Elements();
		while (e.HasMoreElements()) {
			this.attributes.AddElement(e.NextElement());
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 *
	 * Returns:
	 *
	 * <pre>
	 *      SubjectDirectoryAttributes ::= Attributes
	 *      Attributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
	 *      Attribute ::= SEQUENCE
	 *      {
	 *        type AttributeType
	 *        values SET OF AttributeValue
	 *      }
	 *
	 *      AttributeType ::= OBJECT IDENTIFIER
	 *      AttributeValue ::= ANY DEFINED BY AttributeType
	 * </pre>
	 *
	 * @return a ASN1Primitive
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector vec = new Asn1EncodableVector(attributes.Size());
		Enumeration<object> e = attributes.Elements();
		while (e.HasMoreElements()) {
			vec.Add((AttributeX509)e.NextElement());
		}
		return new DerSequence(vec);
	}

	/*
	 * @return Returns the attributes.
	 */
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Asn1.X509.AttributeX509> Attributes {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.AttributeX509>(attributes);
		}
	}
}
