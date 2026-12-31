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

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</see>:
/// Content encryption key delivery mechanisms.
/// </summary>
/// <remarks>
/// <code>
/// KeyAgreeRecipientInfo ::= SEQUENCE {
///     version CMSVersion,  -- always set to 3
///     originator [0] EXPLICIT OriginatorIdentifierOrKey,
///     ukm [1] EXPLICIT UserKeyingMaterial OPTIONAL,
///     keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier,
///     recipientEncryptedKeys RecipientEncryptedKeys
/// }
///
/// UserKeyingMaterial ::= OCTET STRING
/// </code>
/// </remarks>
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
		originator = OriginatorIdentifierOrKey.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.ContextSpecific, 0), true);
		if (seq.GetObjectAt(index) is Asn1TaggedObject) {
			ukm = Asn1OctetString.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.ContextSpecific, 1), true);
		}
		keyEncryptionAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(index++));
		recipientEncryptedKeys = Asn1Sequence.GetInstance(seq.GetObjectAt(index++));
		if (index != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + index);
		}
	}

	/// <summary>Return a KeyAgreeRecipientInfo object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static KeyAgreeRecipientInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return a KeyAgreeRecipientInfo object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="KeyAgreeRecipientInfo"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with KeyAgreeRecipientInfo structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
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
