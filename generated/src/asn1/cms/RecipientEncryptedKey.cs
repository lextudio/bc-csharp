namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</see>:
/// Content encryption key delivery mechanisms.
/// </summary>
/// <remarks>
/// <code>
/// RecipientEncryptedKey ::= SEQUENCE {
///     rid KeyAgreeRecipientIdentifier,
///     encryptedKey EncryptedKey
/// }
/// </code>
/// </remarks>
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

	/// <summary>Return an RecipientEncryptedKey object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static RecipientEncryptedKey GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return a RecipientEncryptedKey object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="RecipientEncryptedKey"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with RecipientEncryptedKey structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(identifier, encryptedKey);
	}
}
