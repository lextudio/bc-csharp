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
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.2.3">RFC 5652</see>:
/// Content encryption key delivery mechanisms.
/// </summary>
/// <remarks>
/// <code>
/// KEKRecipientInfo ::= SEQUENCE {
///     version CMSVersion,  -- always set to 4
///     kekid KEKIdentifier,
///     keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier,
///     encryptedKey EncryptedKey
/// }
/// </code>
/// </remarks>
public partial class KekRecipientInfo : Asn1Encodable {
	private DerInteger version;

	private KekIdentifier kekid;

	private AlgorithmIdentifier keyEncryptionAlgorithm;

	private Asn1OctetString encryptedKey;

	public KekRecipientInfo(KekIdentifier kekid, AlgorithmIdentifier keyEncryptionAlgorithm, Asn1OctetString encryptedKey) {
		this.version = DerInteger.Four;
		this.kekid = kekid;
		this.keyEncryptionAlgorithm = keyEncryptionAlgorithm;
		this.encryptedKey = encryptedKey;
	}

	public KekRecipientInfo(Asn1Sequence seq) {
		if (seq.Count != 4) {
			throw new System.ArgumentException("expected sequence size of 4");
		}
		version = (DerInteger)seq.GetObjectAt(0);
		kekid = KekIdentifier.GetInstance(seq.GetObjectAt(1));
		keyEncryptionAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(2));
		encryptedKey = (Asn1OctetString)seq.GetObjectAt(3);
	}

	/// <summary>Return a KEKRecipientInfo object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static KekRecipientInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return a KEKRecipientInfo object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="KekRecipientInfo"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with KEKRecipientInfo structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static KekRecipientInfo GetInstance(object obj) {
		if (obj is KekRecipientInfo) {
			return (KekRecipientInfo)obj;
		}
		if (obj != null) {
			return new KekRecipientInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual KekIdentifier KekID {
		get {
			return kekid;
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
		v.Add(kekid);
		v.Add(keyEncryptionAlgorithm);
		v.Add(encryptedKey);
		return new DerSequence(v);
	}
}
