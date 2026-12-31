namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BCStyle = Org.BouncyCastle.Asn1.X500.Style.BCStyle;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// This extension may contain further X.500 attributes of the subject. See also
/// RFC 3039.
/// </summary>
/// <seealso cref="BCStyle"/>
/// <remarks>
/// <code>
///     SubjectDirectoryAttributes ::= Attributes
///     Attributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
///     Attribute ::= SEQUENCE
///     {
///       type AttributeType
///       values SET OF AttributeValue
///     }
///
///     AttributeType ::= OBJECT IDENTIFIER
///     AttributeValue ::= ANY DEFINED BY AttributeType
/// </code>
/// </remarks>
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

	/// <summary>
	/// Constructor from ASN1Sequence.
	///
	/// The sequence is of type SubjectDirectoryAttributes:
	/// </summary>
	/// <param name="seq">The ASN.1 sequence.</param>
	/// <remarks>
	/// <code>
	///      SubjectDirectoryAttributes ::= Attributes
	///      Attributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
	///      Attribute ::= SEQUENCE
	///      {
	///        type AttributeType
	///        values SET OF AttributeValue
	///      }
	///
	///      AttributeType ::= OBJECT IDENTIFIER
	///      AttributeValue ::= ANY DEFINED BY AttributeType
	/// </code>
	/// </remarks>
	private SubjectDirectoryAttributes(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("Minimum sequence size is 1");
		}
		Enumeration<object> e = seq.Objects;
		while (e.HasMoreElements()) {
			Asn1Sequence s = Asn1Sequence.GetInstance(e.NextElement());
			attributes.AddElement(AttributeX509.GetInstance(s));
		}
	}

	/// <summary>
	/// Constructor from a vector of attributes.
	///
	/// The vector consists of attributes of type <see cref="AttributeX509">Attribute</see>
	/// </summary>
	/// <param name="attributes">The attributes.</param>
	public SubjectDirectoryAttributes(System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.AttributeX509> attributes) {
		Vector<object> attributes_ = Org.BouncyCastle.Sharpen.NetCollections.From(attributes, (Vector<object>)null);
		Enumeration<object> e = attributes_.Elements();
		while (e.HasMoreElements()) {
			this.attributes.AddElement(e.NextElement());
		}
	}

	/// <summary>
	/// Produce an object suitable for an ASN1OutputStream.
	///
	/// Returns:
	/// </summary>
	/// <returns>a ASN1Primitive</returns>
	/// <remarks>
	/// <code>
	///      SubjectDirectoryAttributes ::= Attributes
	///      Attributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
	///      Attribute ::= SEQUENCE
	///      {
	///        type AttributeType
	///        values SET OF AttributeValue
	///      }
	///
	///      AttributeType ::= OBJECT IDENTIFIER
	///      AttributeValue ::= ANY DEFINED BY AttributeType
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector vec = new Asn1EncodableVector(attributes.Size());
		Enumeration<object> e = attributes.Elements();
		while (e.HasMoreElements()) {
			vec.Add((AttributeX509)e.NextElement());
		}
		return new DerSequence(vec);
	}

	/// <returns>Returns the attributes.</returns>
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Asn1.X509.AttributeX509> Attributes {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.AttributeX509>(attributes);
		}
	}
}
