namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</a>:
 * Content encryption key delivery mechanisms.
 * <pre>
 * OriginatorIdentifierOrKey ::= CHOICE {
 *     issuerAndSerialNumber IssuerAndSerialNumber,
 *     subjectKeyIdentifier [0] SubjectKeyIdentifier,
 *     originatorKey [1] OriginatorPublicKey
 * }
 *
 * SubjectKeyIdentifier ::= OCTET STRING
 * </pre>
 */
public partial class OriginatorIdentifierOrKey : Asn1Encodable, IAsn1Choice {
	private Asn1Encodable id;

	public OriginatorIdentifierOrKey(global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber id) {
		this.id = id;
	}

	/*
	 * @deprecated use version taking a SubjectKeyIdentifier
	 */
	public OriginatorIdentifierOrKey(Asn1OctetString id) : this(new global::Org.BouncyCastle.Asn1.X509.SubjectKeyIdentifier(id.GetOctets())) {
	}

	public OriginatorIdentifierOrKey(global::Org.BouncyCastle.Asn1.X509.SubjectKeyIdentifier id) {
		this.id = new DerTaggedObject(false, 0, id);
	}

	public OriginatorIdentifierOrKey(OriginatorPublicKey id) {
		this.id = new DerTaggedObject(false, 1, id);
	}

	/*
	 * @deprecated use more specific version
	 */
	public OriginatorIdentifierOrKey(Asn1Object id) {
		this.id = id;
	}

	/*
	 * Return an OriginatorIdentifierOrKey object from a tagged object.
	 *
	 * @param o the tagged object holding the object we want.
	 * @param explicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *          tagged object cannot be converted.
	 */
	public static OriginatorIdentifierOrKey GetInstance(Asn1TaggedObject o, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("Can't implicitly tag OriginatorIdentifierOrKey");
		}
		return GetInstance(o.GetExplicitBaseObject());
	}

	/*
	 * Return an OriginatorIdentifierOrKey object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link OriginatorIdentifierOrKey} object
	 * <li> {@link IssuerAndSerialNumber} object
	 * <li> {@link org.bouncycastle.asn1.ASN1TaggedObject#getInstance(java.lang.Object) ASN1TaggedObject} input formats with IssuerAndSerialNumber structure inside
	 * </ul>
	 *
	 * @param o the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static OriginatorIdentifierOrKey GetInstance(object o) {
		if (o == null || o is OriginatorIdentifierOrKey) {
			return (OriginatorIdentifierOrKey)o;
		}
		if (o is global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber) {
			return new OriginatorIdentifierOrKey((global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber)o);
		}
		if (o is Asn1Sequence) {
			return new OriginatorIdentifierOrKey(global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber.GetInstance(o));
		}
		if (o is Asn1TaggedObject) {
			Asn1TaggedObject taggedObject = (Asn1TaggedObject)o;
			if (taggedObject.HasContextTag(0)) {
				return new OriginatorIdentifierOrKey(global::Org.BouncyCastle.Asn1.X509.SubjectKeyIdentifier.GetInstance(taggedObject, false));
			}
			if (taggedObject.HasContextTag(1)) {
				return new OriginatorIdentifierOrKey(OriginatorPublicKey.GetInstance(taggedObject, false));
			}
		}
		throw new System.ArgumentException("Invalid OriginatorIdentifierOrKey: " + o.GetType().GetName());
	}

	public virtual Asn1Encodable ID {
		get {
			return id;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber IssuerAndSerialNumber {
		get {
			if (id is global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber) {
				return (global::Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber)id;
			}
			return null;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.SubjectKeyIdentifier SubjectKeyIdentifier {
		get {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(id, 0);
			return tag0 == null ? null : global::Org.BouncyCastle.Asn1.X509.SubjectKeyIdentifier.GetInstance(tag0, false);
		}
	}

	public virtual OriginatorPublicKey OriginatorKey {
		get {
			Asn1TaggedObject tag1 = Asn1TaggedObject.GetContextOptional(id, 1);
			return tag1 == null ? null : OriginatorPublicKey.GetInstance(tag1, false);
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		return id.ToAsn1Object();
	}
}
