namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-6.2.1">RFC 5652</a>:
 * Content encryption key delivery mechanisms.
 * <pre>
 * KeyTransRecipientInfo ::= SEQUENCE {
 *     version CMSVersion,  -- always set to 0 or 2
 *     rid RecipientIdentifier,
 *     keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier,
 *     encryptedKey EncryptedKey
 * }
 * </pre>
 */
public partial class KeyTransRecipientInfo : Asn1Encodable {
	private DerInteger version;

	private global::Org.BouncyCastle.Asn1.Cms.RecipientIdentifier rid;

	private AlgorithmIdentifier keyEncryptionAlgorithm;

	private Asn1OctetString encryptedKey;

	public KeyTransRecipientInfo(global::Org.BouncyCastle.Asn1.Cms.RecipientIdentifier rid, AlgorithmIdentifier keyEncryptionAlgorithm, Asn1OctetString encryptedKey) {
		if (rid.ToAsn1Object() is Asn1TaggedObject) {
			this.version = DerInteger.Two;
		}
		else {
			this.version = DerInteger.Zero;
		}
		this.rid = rid;
		this.keyEncryptionAlgorithm = keyEncryptionAlgorithm;
		this.encryptedKey = encryptedKey;
	}

	private KeyTransRecipientInfo(Asn1Sequence seq) {
		if (seq.Count != 4) {
			throw new System.ArgumentException("expected sequence size of 4");
		}
		this.version = (DerInteger)seq.GetObjectAt(0);
		this.rid = global::Org.BouncyCastle.Asn1.Cms.RecipientIdentifier.GetInstance(seq.GetObjectAt(1));
		this.keyEncryptionAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(2));
		this.encryptedKey = (Asn1OctetString)seq.GetObjectAt(3);
	}

	/*
	 * Return a KeyTransRecipientInfo object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link KeyTransRecipientInfo} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with KeyTransRecipientInfo structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static KeyTransRecipientInfo GetInstance(object obj) {
		if (obj is KeyTransRecipientInfo) {
			return (KeyTransRecipientInfo)obj;
		}
		if (obj != null) {
			return new KeyTransRecipientInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Cms.RecipientIdentifier RecipientIdentifier {
		get {
			return rid;
		}
	}

	public virtual AlgorithmIdentifier KeyEncryptionAlgorithm {
		get {
			return keyEncryptionAlgorithm;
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
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(version);
		v.Add(rid);
		v.Add(keyEncryptionAlgorithm);
		v.Add(encryptedKey);
		return new DerSequence(v);
	}
}
