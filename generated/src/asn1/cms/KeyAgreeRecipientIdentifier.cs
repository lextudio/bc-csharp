namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</see>:
/// Content encryption key delivery mechanisms.
/// </summary>
/// <remarks>
/// <code>
/// KeyAgreeRecipientIdentifier ::= CHOICE {
///     issuerAndSerialNumber IssuerAndSerialNumber,
///     rKeyId [0] IMPLICIT RecipientKeyIdentifier }
/// </code>
/// </remarks>
public partial class KeyAgreeRecipientIdentifier : Asn1Encodable, IAsn1Choice {
	private global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber issuerSerial;

	private RecipientKeyIdentifier rKeyID;

	/// <summary>Return an KeyAgreeRecipientIdentifier object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static KeyAgreeRecipientIdentifier GetInstance(Asn1TaggedObject obj, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("choice item must be explicitly tagged");
		}
		return GetInstance(obj.ExplicitBaseObject);
	}

	/// <summary>Return an KeyAgreeRecipientIdentifier object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> <see cref="KeyAgreeRecipientIdentifier"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with IssuerAndSerialNumber structure inside
	/// </description></item><item><description> <see cref="Asn1TaggedObject.GetInstance">ASN1TaggedObject</see> with tag value 0: a KeyAgreeRecipientIdentifier data structure
	/// </description></item></list>
	/// <para>
	/// Note: no byte[] input!</para><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		if (issuerSerial != null) {
			return issuerSerial.ToAsn1Object();
		}
		return new DerTaggedObject(false, 0, rKeyID);
	}
}
