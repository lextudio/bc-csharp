namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-5.3">RFC 5652</see>:
/// Signature container per Signer, see <see cref="SignerIdentifier"/>.
/// </summary>
/// <remarks>
/// <code>
/// PKCS#7:
///
/// SignerInfo ::= SEQUENCE {
///     version                   Version,
///     sid                       SignerIdentifier,
///     digestAlgorithm           DigestAlgorithmIdentifier,
///     authenticatedAttributes   [0] IMPLICIT Attributes OPTIONAL,
///     digestEncryptionAlgorithm DigestEncryptionAlgorithmIdentifier,
///     encryptedDigest           EncryptedDigest,
///     unauthenticatedAttributes [1] IMPLICIT Attributes OPTIONAL
/// }
///
/// EncryptedDigest ::= OCTET STRING
///
/// DigestAlgorithmIdentifier ::= AlgorithmIdentifier
///
/// DigestEncryptionAlgorithmIdentifier ::= AlgorithmIdentifier
///
/// -----------------------------------------
///
/// RFC 5652:
///
/// SignerInfo ::= SEQUENCE {
///     version            CMSVersion,
///     sid                SignerIdentifier,
///     digestAlgorithm    DigestAlgorithmIdentifier,
///     signedAttrs        [0] IMPLICIT SignedAttributes OPTIONAL,
///     signatureAlgorithm SignatureAlgorithmIdentifier,
///     signature          SignatureValue,
///     unsignedAttrs      [1] IMPLICIT UnsignedAttributes OPTIONAL
/// }
///
/// -- SignerIdentifier referenced certificates are at containing
/// -- SignedData certificates element.
///
/// SignerIdentifier ::= CHOICE {
///     issuerAndSerialNumber IssuerAndSerialNumber,
///     subjectKeyIdentifier  [0] SubjectKeyIdentifier }
///
/// -- See Attributes for generalized SET OF Attribute
///
/// SignedAttributes   ::= SET SIZE (1..MAX) OF Attribute
/// UnsignedAttributes ::= SET SIZE (1..MAX) OF Attribute
///
/// Attribute ::= SEQUENCE {
///     attrType   OBJECT IDENTIFIER,
///     attrValues SET OF AttributeValue }
///
/// AttributeValue ::= ANY
///
/// SignatureValue ::= OCTET STRING
/// </code>
/// </remarks>
public partial class SignerInfo : Asn1Encodable {
	private DerInteger version;

	private SignerIdentifier sid;

	private AlgorithmIdentifier digAlgorithm;

	private Asn1Set authenticatedAttributes;

	private AlgorithmIdentifier digEncryptionAlgorithm;

	private Asn1OctetString encryptedDigest;

	private Asn1Set unauthenticatedAttributes;

	/// <summary>Return a SignerInfo object from the given input</summary>
	/// <param name="o">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="SignerInfo"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with SignerInfo structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static SignerInfo GetInstance(object o) {
		if (o is SignerInfo) {
			return (SignerInfo)o;
		}
		else if (o != null) {
			return new SignerInfo(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	/// <param name="digAlgorithm">CMS knows as 'digestAlgorithm'</param>
	/// <param name="authenticatedAttributes">CMS knows as 'signedAttrs'</param>
	/// <param name="digEncryptionAlgorithm">CMS knows as 'signatureAlgorithm'</param>
	/// <param name="encryptedDigest">CMS knows as 'signature'</param>
	/// <param name="unauthenticatedAttributes">CMS knows as 'unsignedAttrs'</param>
	public SignerInfo(SignerIdentifier sid, AlgorithmIdentifier digAlgorithm, Asn1Set authenticatedAttributes, AlgorithmIdentifier digEncryptionAlgorithm, Asn1OctetString encryptedDigest, Asn1Set unauthenticatedAttributes) {
		if (sid.IsTagged) {
			this.version = DerInteger.Three;
		}
		else {
			this.version = DerInteger.One;
		}
		this.sid = sid;
		this.digAlgorithm = digAlgorithm;
		this.authenticatedAttributes = authenticatedAttributes;
		this.digEncryptionAlgorithm = digEncryptionAlgorithm;
		this.encryptedDigest = encryptedDigest;
		this.unauthenticatedAttributes = unauthenticatedAttributes;
	}

	/// <param name="digAlgorithm">CMS knows as 'digestAlgorithm'</param>
	/// <param name="authenticatedAttributes">CMS knows as 'signedAttrs'</param>
	/// <param name="digEncryptionAlgorithm">CMS knows as 'signatureAlgorithm'</param>
	/// <param name="encryptedDigest">CMS knows as 'signature'</param>
	/// <param name="unauthenticatedAttributes">CMS knows as 'unsignedAttrs'</param>
	public SignerInfo(SignerIdentifier sid, AlgorithmIdentifier digAlgorithm, Attributes authenticatedAttributes, AlgorithmIdentifier digEncryptionAlgorithm, Asn1OctetString encryptedDigest, Attributes unauthenticatedAttributes) {
		if (sid.IsTagged) {
			this.version = DerInteger.Three;
		}
		else {
			this.version = DerInteger.One;
		}
		this.sid = sid;
		this.digAlgorithm = digAlgorithm;
		this.authenticatedAttributes = Asn1Set.GetInstance(authenticatedAttributes);
		this.digEncryptionAlgorithm = digEncryptionAlgorithm;
		this.encryptedDigest = encryptedDigest;
		this.unauthenticatedAttributes = Asn1Set.GetInstance(unauthenticatedAttributes);
	}

	private SignerInfo(Asn1Sequence seq) {
		// version, sid, digestAlgorithm, digestEncryptionAlgorithm and encryptedDigest are required
		if (seq.Count < 5) {
			throw new System.ArgumentException("bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.Objects;
		version = DerInteger.GetInstance(e.NextElement());
		sid = SignerIdentifier.GetInstance(e.NextElement());
		digAlgorithm = AlgorithmIdentifier.GetInstance(e.NextElement());
		object obj = e.NextElement();
		if (obj is Asn1TaggedObject) {
			authenticatedAttributes = Asn1Set.GetInstance(Asn1TaggedObject.GetInstance(obj, IBerTags.ContextSpecific, 0), false);
			digEncryptionAlgorithm = AlgorithmIdentifier.GetInstance(e.NextElement());
		}
		else {
			authenticatedAttributes = null;
			digEncryptionAlgorithm = AlgorithmIdentifier.GetInstance(obj);
		}
		encryptedDigest = Asn1OctetString.GetInstance(e.NextElement());
		if (e.HasMoreElements()) {
			unauthenticatedAttributes = Asn1Set.GetInstance(Asn1TaggedObject.GetInstance(e.NextElement(), IBerTags.ContextSpecific, 1), false);
		}
		else {
			unauthenticatedAttributes = null;
		}
		if (e.HasMoreElements()) {
			throw new System.ArgumentException("unexpected element after unsignedAttrs");
		}
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual SignerIdentifier SID {
		get {
			return sid;
		}
	}

	public virtual Asn1Set AuthenticatedAttributes {
		get {
			return authenticatedAttributes;
		}
	}

	public virtual AlgorithmIdentifier DigestAlgorithm {
		get {
			return digAlgorithm;
		}
	}

	public virtual Asn1OctetString EncryptedDigest {
		get {
			return encryptedDigest;
		}
	}

	public virtual AlgorithmIdentifier DigestEncryptionAlgorithm {
		get {
			return digEncryptionAlgorithm;
		}
	}

	public virtual Asn1Set UnauthenticatedAttributes {
		get {
			return unauthenticatedAttributes;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(7);
		v.Add(version);
		v.Add(sid);
		v.Add(digAlgorithm);
		if (authenticatedAttributes != null) {
			v.Add(new DerTaggedObject(false, 0, authenticatedAttributes));
		}
		v.Add(digEncryptionAlgorithm);
		v.Add(encryptedDigest);
		if (unauthenticatedAttributes != null) {
			v.Add(new DerTaggedObject(false, 1, unauthenticatedAttributes));
		}
		return new DerSequence(v);
	}
}
