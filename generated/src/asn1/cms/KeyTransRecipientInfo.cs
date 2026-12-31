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

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.2.1">RFC 5652</see>:
/// Content encryption key delivery mechanisms.
/// </summary>
/// <remarks>
/// <code>
/// KeyTransRecipientInfo ::= SEQUENCE {
///     version CMSVersion,  -- always set to 0 or 2
///     rid RecipientIdentifier,
///     keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier,
///     encryptedKey EncryptedKey
/// }
/// </code>
/// </remarks>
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

	/// <summary>Return a KeyTransRecipientInfo object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="KeyTransRecipientInfo"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with KeyTransRecipientInfo structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(version);
		v.Add(rid);
		v.Add(keyEncryptionAlgorithm);
		v.Add(encryptedKey);
		return new DerSequence(v);
	}
}
