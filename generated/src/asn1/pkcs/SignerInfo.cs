namespace Org.BouncyCastle.Asn1.Pkcs;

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

/// <summary>a PKCS#7 signer info object.</summary>
public partial class SignerInfo : Asn1Encodable {
	private DerInteger version;

	private global::Org.BouncyCastle.Asn1.Pkcs.IssuerAndSerialNumber issuerAndSerialNumber;

	private AlgorithmIdentifier digAlgorithm;

	private Asn1Set authenticatedAttributes;

	private AlgorithmIdentifier digEncryptionAlgorithm;

	private Asn1OctetString encryptedDigest;

	private Asn1Set unauthenticatedAttributes;

	public static SignerInfo GetInstance(object o) {
		if (o is SignerInfo) {
			return (SignerInfo)o;
		}
		else if (o is Asn1Sequence) {
			return new SignerInfo((Asn1Sequence)o);
		}
		throw new System.ArgumentException("unknown object in factory: " + o.GetType().GetName());
	}

	public SignerInfo(DerInteger version, global::Org.BouncyCastle.Asn1.Pkcs.IssuerAndSerialNumber issuerAndSerialNumber, AlgorithmIdentifier digAlgorithm, Asn1Set authenticatedAttributes, AlgorithmIdentifier digEncryptionAlgorithm, Asn1OctetString encryptedDigest, Asn1Set unauthenticatedAttributes) {
		this.version = version;
		this.issuerAndSerialNumber = issuerAndSerialNumber;
		this.digAlgorithm = digAlgorithm;
		this.authenticatedAttributes = authenticatedAttributes;
		this.digEncryptionAlgorithm = digEncryptionAlgorithm;
		this.encryptedDigest = encryptedDigest;
		this.unauthenticatedAttributes = unauthenticatedAttributes;
	}

	public SignerInfo(Asn1Sequence seq) {
		if (seq.Count < 5 || seq.Count > 7) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.Objects;
		version = DerInteger.GetInstance(e.NextElement());
		issuerAndSerialNumber = global::Org.BouncyCastle.Asn1.Pkcs.IssuerAndSerialNumber.GetInstance(e.NextElement());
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
			throw new System.ArgumentException("unexpected element after unauthenticatedAttributes");
		}
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Pkcs.IssuerAndSerialNumber IssuerAndSerialNumber {
		get {
			return issuerAndSerialNumber;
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
	/// <remarks>
	/// <code>
	///  SignerInfo ::= SEQUENCE {
	///      version Version,
	///      issuerAndSerialNumber IssuerAndSerialNumber,
	///      digestAlgorithm DigestAlgorithmIdentifier,
	///      authenticatedAttributes [0] IMPLICIT Attributes OPTIONAL,
	///      digestEncryptionAlgorithm DigestEncryptionAlgorithmIdentifier,
	///      encryptedDigest EncryptedDigest,
	///      unauthenticatedAttributes [1] IMPLICIT Attributes OPTIONAL
	///  }
	///
	///  EncryptedDigest ::= OCTET STRING
	///
	///  DigestAlgorithmIdentifier ::= AlgorithmIdentifier
	///
	///  DigestEncryptionAlgorithmIdentifier ::= AlgorithmIdentifier
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(7);
		v.Add(version);
		v.Add(issuerAndSerialNumber);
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
