namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-6.2.1">RFC 5652</a>:
 * Content encryption key delivery mechanisms.
 * <pre>
 * RecipientIdentifier ::= CHOICE {
 *     issuerAndSerialNumber IssuerAndSerialNumber,
 *     subjectKeyIdentifier [0] SubjectKeyIdentifier
 * }
 *
 * SubjectKeyIdentifier ::= OCTET STRING
 * </pre>
 */
public partial class RecipientIdentifier : Asn1Encodable, IAsn1Choice {
	private Asn1Encodable id;

	public RecipientIdentifier(IssuerAndSerialNumber id) {
		this.id = id;
	}

	public RecipientIdentifier(Asn1OctetString id) {
		this.id = new DerTaggedObject(false, 0, id);
	}

	public RecipientIdentifier(Asn1Object id) {
		this.id = id;
	}

	/*
	 * Return a RecipientIdentifier object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link RecipientIdentifier} object
	 * <li> {@link IssuerAndSerialNumber} object
	 * <li> {@link org.bouncycastle.asn1.ASN1OctetString#getInstance(java.lang.Object) ASN1OctetString} input formats (OctetString, byte[]) with value of KeyIdentifier in DER form
	 * <li> {@link org.bouncycastle.asn1.ASN1Primitive ASN1Primitive} for RecipientIdentifier constructor
	 * </ul>
	 *
	 * @param o the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static RecipientIdentifier GetInstance(object o) {
		if (o == null || o is RecipientIdentifier) {
			return (RecipientIdentifier)o;
		}
		if (o is IssuerAndSerialNumber) {
			return new RecipientIdentifier((IssuerAndSerialNumber)o);
		}
		if (o is Asn1OctetString) {
			return new RecipientIdentifier((Asn1OctetString)o);
		}
		if (o is Asn1Object) {
			return new RecipientIdentifier((Asn1Object)o);
		}
		throw new System.ArgumentException("Illegal object in RecipientIdentifier: " + o.GetType().GetName());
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
			return IssuerAndSerialNumber.GetInstance(id);
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		return id.ToAsn1Object();
	}
}
