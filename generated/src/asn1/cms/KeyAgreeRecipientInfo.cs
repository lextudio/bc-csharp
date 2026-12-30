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
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</a>:
 * Content encryption key delivery mechanisms.
 * <p>
 * <pre>
 * KeyAgreeRecipientInfo ::= SEQUENCE {
 *     version CMSVersion,  -- always set to 3
 *     originator [0] EXPLICIT OriginatorIdentifierOrKey,
 *     ukm [1] EXPLICIT UserKeyingMaterial OPTIONAL,
 *     keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier,
 *     recipientEncryptedKeys RecipientEncryptedKeys
 * }
 *
 * UserKeyingMaterial ::= OCTET STRING
 * </pre>
 */
public partial class KeyAgreeRecipientInfo : Asn1Encodable {
	private DerInteger version;

	private OriginatorIdentifierOrKey originator;

	private Asn1OctetString ukm;

	private AlgorithmIdentifier keyEncryptionAlgorithm;

	private Asn1Sequence recipientEncryptedKeys;

	public KeyAgreeRecipientInfo(OriginatorIdentifierOrKey originator, Asn1OctetString ukm, AlgorithmIdentifier keyEncryptionAlgorithm, Asn1Sequence recipientEncryptedKeys) {
		this.version = DerInteger.Three;
		this.originator = originator;
		this.ukm = ukm;
		this.keyEncryptionAlgorithm = keyEncryptionAlgorithm;
		this.recipientEncryptedKeys = recipientEncryptedKeys;
	}

	private KeyAgreeRecipientInfo(Asn1Sequence seq) {
		if (seq.Count < 4 || seq.Count > 5) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int index = 0;
		version = DerInteger.GetInstance(seq.GetObjectAt(index++));
		originator = OriginatorIdentifierOrKey.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.CONTEXT_SPECIFIC, 0), true);
		if (seq.GetObjectAt(index) is Asn1TaggedObject) {
			ukm = Asn1OctetString.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.CONTEXT_SPECIFIC, 1), true);
		}
		keyEncryptionAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(index++));
		recipientEncryptedKeys = Asn1Sequence.GetInstance(seq.GetObjectAt(index++));
		if (index != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + index);
		}
	}

	/*
	 * Return a KeyAgreeRecipientInfo object from a tagged object.
	 *
	 * @param obj the tagged object holding the object we want.
	 * @param explicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *          tagged object cannot be converted.
	 */
	public static KeyAgreeRecipientInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/*
	 * Return a KeyAgreeRecipientInfo object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link KeyAgreeRecipientInfo} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with KeyAgreeRecipientInfo structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static KeyAgreeRecipientInfo GetInstance(object obj) {
		if (obj is KeyAgreeRecipientInfo) {
			return (KeyAgreeRecipientInfo)obj;
		}
		if (obj != null) {
			return new KeyAgreeRecipientInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual OriginatorIdentifierOrKey Originator {
		get {
			return originator;
		}
	}

	public virtual Asn1OctetString UserKeyingMaterial {
		get {
			return ukm;
		}
	}

	public virtual AlgorithmIdentifier KeyEncryptionAlgorithm {
		get {
			return keyEncryptionAlgorithm;
		}
	}

	public virtual Asn1Sequence RecipientEncryptedKeys {
		get {
			return recipientEncryptedKeys;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		v.Add(version);
		v.Add(new DerTaggedObject(true, 0, originator));
		if (ukm != null) {
			v.Add(new DerTaggedObject(true, 1, ukm));
		}
		v.Add(keyEncryptionAlgorithm);
		v.Add(recipientEncryptedKeys);
		return new DerSequence(v);
	}
}
