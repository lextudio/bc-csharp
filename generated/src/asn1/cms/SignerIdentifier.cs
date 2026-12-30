namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-5.3">RFC 5652</a>:
 * Identify who signed the containing {@link SignerInfo} object.
 * <p>
 * The certificates referred to by this are at containing {@link SignedData} structure.
 * <p>
 * <pre>
 * SignerIdentifier ::= CHOICE {
 *     issuerAndSerialNumber IssuerAndSerialNumber,
 *     subjectKeyIdentifier [0] SubjectKeyIdentifier
 * }
 *
 * SubjectKeyIdentifier ::= OCTET STRING
 * </pre>
 */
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

	/*
	 * Return a SignerIdentifier object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link SignerIdentifier} object
	 * <li> {@link IssuerAndSerialNumber} object
	 * <li> {@link org.bouncycastle.asn1.ASN1OctetString#getInstance(java.lang.Object) ASN1OctetString} input formats with SignerIdentifier structure inside
	 * <li> {@link org.bouncycastle.asn1.ASN1Primitive ASN1Primitive} for SignerIdentifier constructor.
	 * </ul>
	 *
	 * @param o the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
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

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		return id.ToAsn1Object();
	}
}
