namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-10.2.7">RFC 5652</see>: OtherKeyAttribute object.
/// </summary>
/// <remarks>
/// <code>
/// OtherKeyAttribute ::= SEQUENCE {
///     keyAttrId OBJECT IDENTIFIER,
///     keyAttr ANY DEFINED BY keyAttrId OPTIONAL
/// }
/// </code>
/// </remarks>
public partial class OtherKeyAttribute : Asn1Encodable {
	private DerObjectIdentifier keyAttrId;

	private Asn1Encodable keyAttr;

	/// <summary>Return an OtherKeyAttribute object from the given object.</summary>
	/// <param name="o">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="OtherKeyAttribute"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with OtherKeyAttribute structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static OtherKeyAttribute GetInstance(object o) {
		if (o is OtherKeyAttribute) {
			return (OtherKeyAttribute)o;
		}
		if (o != null) {
			return new OtherKeyAttribute(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private OtherKeyAttribute(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		keyAttrId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			keyAttr = seq.GetObjectAt(1);
		}
	}

	public OtherKeyAttribute(DerObjectIdentifier keyAttrId, Asn1Encodable keyAttr) {
		this.keyAttrId = keyAttrId;
		this.keyAttr = keyAttr;
	}

	public virtual DerObjectIdentifier KeyAttrId {
		get {
			return keyAttrId;
		}
	}

	public virtual Asn1Encodable KeyAttr {
		get {
			return keyAttr;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(keyAttrId);
		if (keyAttr != null) {
			v.Add(keyAttr);
		}
		return new DerSequence(v);
	}
}
