namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</a>:
 * Content encryption key delivery mechanisms.
 * <p>
 * <pre>
 * KeyAgreeRecipientIdentifier ::= CHOICE {
 *     issuerAndSerialNumber IssuerAndSerialNumber,
 *     rKeyId [0] IMPLICIT RecipientKeyIdentifier }
 * </pre>
 */
public partial class KeyAgreeRecipientIdentifier : Asn1Encodable, IAsn1Choice {
	private global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber issuerSerial;

	private RecipientKeyIdentifier rKeyID;

	/*
	 * Return an KeyAgreeRecipientIdentifier object from a tagged object.
	 *
	 * @param obj the tagged object holding the object we want.
	 * @param explicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *          tagged object cannot be converted.
	 */
	public static KeyAgreeRecipientIdentifier GetInstance(Asn1TaggedObject obj, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("choice item must be explicitly tagged");
		}
		return GetInstance(obj.GetExplicitBaseObject());
	}

	/*
	 * Return an KeyAgreeRecipientIdentifier object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> {@link KeyAgreeRecipientIdentifier} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with IssuerAndSerialNumber structure inside
	 * <li> {@link org.bouncycastle.asn1.ASN1TaggedObject#getInstance(java.lang.Object) ASN1TaggedObject} with tag value 0: a KeyAgreeRecipientIdentifier data structure
	 * </ul>
	 * <p>
	 * Note: no byte[] input!
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static KeyAgreeRecipientIdentifier GetInstance(object obj) {
		if (obj == null || obj is KeyAgreeRecipientIdentifier) {
			return (KeyAgreeRecipientIdentifier)obj;
		}
		if (obj is Asn1TaggedObject) {
			Asn1TaggedObject taggedObject = (Asn1TaggedObject)obj;
			if (taggedObject.HasContextTag(0)) {
				return new KeyAgreeRecipientIdentifier(RecipientKeyIdentifier.GetInstance(taggedObject, false));
			}
			throw new System.ArgumentException("Invalid KeyAgreeRecipientIdentifier tag: " + Asn1Utilities.GetTagText(taggedObject));
		}
		return new KeyAgreeRecipientIdentifier(global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber.GetInstance(obj));
	}

	public KeyAgreeRecipientIdentifier(global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber issuerSerial) {
		this.issuerSerial = issuerSerial;
		this.rKeyID = null;
	}

	public KeyAgreeRecipientIdentifier(RecipientKeyIdentifier rKeyID) {
		this.issuerSerial = null;
		this.rKeyID = rKeyID;
	}

	public virtual global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber IssuerAndSerialNumber {
		get {
			return issuerSerial;
		}
	}

	public virtual RecipientKeyIdentifier RKeyID {
		get {
			return rKeyID;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		if (issuerSerial != null) {
			return issuerSerial.ToAsn1Object();
		}
		return new DerTaggedObject(false, 0, rKeyID);
	}
}
