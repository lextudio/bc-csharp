namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</a>:
 * Content encryption key delivery mechanisms.
 * <pre>
 * RecipientEncryptedKey ::= SEQUENCE {
 *     rid KeyAgreeRecipientIdentifier,
 *     encryptedKey EncryptedKey
 * }
 * </pre>
 */
public partial class RecipientEncryptedKey : Asn1Encodable {
	private KeyAgreeRecipientIdentifier identifier;

	private Asn1OctetString encryptedKey;

	private RecipientEncryptedKey(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		identifier = KeyAgreeRecipientIdentifier.GetInstance(seq.GetObjectAt(0));
		encryptedKey = (Asn1OctetString)seq.GetObjectAt(1);
	}

	public RecipientEncryptedKey(KeyAgreeRecipientIdentifier id, Asn1OctetString encryptedKey) {
		this.identifier = id;
		this.encryptedKey = encryptedKey;
	}

	/*
	 * Return an RecipientEncryptedKey object from a tagged object.
	 *
	 * @param obj the tagged object holding the object we want.
	 * @param explicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *          tagged object cannot be converted.
	 */
	public static RecipientEncryptedKey GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/*
	 * Return a RecipientEncryptedKey object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link RecipientEncryptedKey} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with RecipientEncryptedKey structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static RecipientEncryptedKey GetInstance(object obj) {
		if (obj is RecipientEncryptedKey) {
			return (RecipientEncryptedKey)obj;
		}
		if (obj != null) {
			return new RecipientEncryptedKey(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual KeyAgreeRecipientIdentifier Identifier {
		get {
			return identifier;
		}
	}

	public virtual Asn1OctetString EncryptedKey {
		get {
			return encryptedKey;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(identifier, encryptedKey);
	}
}
