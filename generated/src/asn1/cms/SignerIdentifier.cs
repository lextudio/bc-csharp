namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-5.3">RFC 5652</see>:
/// Identify who signed the containing <see cref="SignerInfo"/> object.
/// </summary>
/// <remarks>
/// <para>
/// The certificates referred to by this are at containing <see cref="SignedData"/> structure.
/// </para><para>
/// <code>
/// SignerIdentifier ::= CHOICE {
///     issuerAndSerialNumber IssuerAndSerialNumber,
///     subjectKeyIdentifier [0] SubjectKeyIdentifier
/// }
///
/// SubjectKeyIdentifier ::= OCTET STRING
/// </code></para>
/// </remarks>
public partial class SignerIdentifier : Asn1Encodable, IAsn1Choice {
	private Asn1Encodable id;

	public SignerIdentifier(IssuerAndSerialNumber id) {
		this.id = id;
	}

	public SignerIdentifier(Asn1OctetString id) {
		this.id = new DerTaggedObject(false, 0, id);
	}

	public SignerIdentifier(Asn1Object id) {
		this.id = id;
	}

	/// <summary>Return a SignerIdentifier object from the given object.</summary>
	/// <param name="o">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="SignerIdentifier"/> object
	/// </description></item><item><description> <see cref="IssuerAndSerialNumber"/> object
	/// </description></item><item><description> <see cref="Asn1OctetString.GetInstance">ASN1OctetString</see> input formats with SignerIdentifier structure inside
	/// </description></item><item><description> <see cref="Asn1Object">ASN1Primitive</see> for SignerIdentifier constructor.
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static SignerIdentifier GetInstance(object o) {
		if (o == null || o is SignerIdentifier) {
			return (SignerIdentifier)o;
		}
		if (o is IssuerAndSerialNumber) {
			return new SignerIdentifier((IssuerAndSerialNumber)o);
		}
		if (o is Asn1OctetString) {
			return new SignerIdentifier((Asn1OctetString)o);
		}
		if (o is Asn1Object) {
			return new SignerIdentifier((Asn1Object)o);
		}
		throw new System.ArgumentException("Illegal object in SignerIdentifier: " + o.GetType().GetName());
	}

	public virtual bool IsTagged {
		get {
			return (id is Asn1TaggedObject);
		}
	}

	public virtual Asn1Encodable ID {
		get {
			if (id is Asn1TaggedObject) {
				return Asn1OctetString.GetInstance((Asn1TaggedObject)id, false);
			}
			return id;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		return id.ToAsn1Object();
	}
}
