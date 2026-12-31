namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// <code>
/// DeltaCertificateDescriptor ::= SEQUENCE {
///   serialNumber          CertificateSerialNumber,
///   signature             [0] EXPLICIT AlgorithmIdentifier {SIGNATURE_ALGORITHM, {...}} OPTIONAL,
///   issuer                [1] EXPLICIT Name OPTIONAL,
///   validity              [2] EXPLICIT Validity OPTIONAL,
///   subject               [3] EXPLICIT Name OPTIONAL,
///   subjectPublicKeyInfo  SubjectPublicKeyInfo,
///   extensions            [4] EXPLICIT Extensions{CertExtensions} OPTIONAL,
///   signatureValue        BIT STRING
/// }
/// </code>
/// </summary>
public partial class DeltaCertificateDescriptor : Asn1Encodable {
	private readonly DerInteger serialNumber;

	private readonly AlgorithmIdentifier signature;

	private readonly X500Name issuer;

	private readonly global::Org.BouncyCastle.Asn1.X509.Validity validity;

	private readonly X500Name subject;

	private readonly global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo subjectPublicKeyInfo;

	private readonly global::Org.BouncyCastle.Asn1.X509.Extensions extensions;

	private readonly DerBitString signatureValue;

	public static DeltaCertificateDescriptor GetInstance(object obj) {
		if (obj is DeltaCertificateDescriptor) {
			return (DeltaCertificateDescriptor)obj;
		}
		else if (obj != null) {
			return new DeltaCertificateDescriptor(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Retrieve a DeltaCertificateDescriptor for a passed in Extensions object, if present.</summary>
	/// <param name="extensions">the extensions object to be examined.</param>
	/// <returns>the DeltaCertificateDescriptor, null if the extension is not present.</returns>
	public static DeltaCertificateDescriptor FromExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		global::Org.BouncyCastle.Asn1.X509.Extensions extensions_ = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(extensions);
		return GetInstance(global::Org.BouncyCastle.Asn1.X509.Extensions.GetExtensionParsedValue(extensions_, Extension.deltaCertificateDescriptor));
	}

	private DeltaCertificateDescriptor(Asn1Sequence seq) {
		int count = seq.Count;
		int pos = 0;
		if (count < 3) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		DerInteger serialNumber = DerInteger.GetInstance(seq.GetObjectAt(pos++));
		AlgorithmIdentifier signature = null;
		X500Name issuer = null;
		global::Org.BouncyCastle.Asn1.X509.Validity validity = null;
		X500Name subject = null;
		// signature [0], issuer [1], validity [2] and subject [3], each optional, at most once and in that order
		int lastTagNo = -1;
		Asn1TaggedObject tagged;
		while (pos < count && (tagged = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos))) != null && tagged.TagNo <= 3) {
			if (tagged.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tagged.TagNo + "] repeated or out of order");
			}
			lastTagNo = tagged.TagNo;
			pos++;
			switch (tagged.TagNo) {
			case 0:
				signature = AlgorithmIdentifier.GetInstance(tagged, true);
				break;
			case 1:
				issuer = X500Name.GetInstance(tagged, true);
				// issuer
				break;
			case 2:
				validity = global::Org.BouncyCastle.Asn1.X509.Validity.GetInstance(tagged, true);
				break;
			case 3:
				subject = X500Name.GetInstance(tagged, true);
				// subject
				break;
			}
		}
		if (pos >= count) {
			throw new System.ArgumentException("missing subjectPublicKeyInfo");
		}
		global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo subjectPublicKeyInfo = global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo.GetInstance(seq.GetObjectAt(pos++));
		global::Org.BouncyCastle.Asn1.X509.Extensions extensions = null;
		if (pos < count) {
			Asn1TaggedObject tag4 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 4);
			if (tag4 != null) {
				pos++;
				extensions = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(tag4, true);
			}
		}
		if (pos != count - 1) {
			throw new System.ArgumentException("unexpected element at position " + pos);
		}
		DerBitString signatureValue = DerBitString.GetInstance(seq.GetObjectAt(pos));
		if (signatureValue.PadBits != 0) {
			throw new System.ArgumentException("signature BIT STRING not octet aligned");
		}
		this.serialNumber = serialNumber;
		this.signature = signature;
		this.issuer = issuer;
		this.validity = validity;
		this.subject = subject;
		this.subjectPublicKeyInfo = subjectPublicKeyInfo;
		this.extensions = extensions;
		this.signatureValue = signatureValue;
	}

	public DeltaCertificateDescriptor(DerInteger serialNumber, AlgorithmIdentifier signature, global::Org.BouncyCastle.Asn1.X509.X509Name issuer, global::Org.BouncyCastle.Asn1.X509.Validity validity, global::Org.BouncyCastle.Asn1.X509.X509Name subject, global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo subjectPublicKeyInfo, global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions, DerBitString signatureValue) {
		X500Name issuer_ = X500Name.GetInstance(issuer);
		X500Name subject_ = X500Name.GetInstance(subject);
		global::Org.BouncyCastle.Asn1.X509.Extensions extensions_ = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(extensions);
		if (serialNumber == null) {
			throw new System.ArgumentNullException(null, "'serialNumber' cannot be null");
		}
		if (subjectPublicKeyInfo == null) {
			throw new System.ArgumentNullException(null, "'subjectPublicKeyInfo' cannot be null");
		}
		if (signatureValue == null) {
			throw new System.ArgumentNullException(null, "'signatureValue' cannot be null");
		}
		this.serialNumber = serialNumber;
		this.signature = signature;
		this.issuer = issuer_;
		this.validity = validity;
		this.subject = subject_;
		this.subjectPublicKeyInfo = subjectPublicKeyInfo;
		this.extensions = extensions_;
		this.signatureValue = signatureValue;
	}

	public virtual DerInteger SerialNumber {
		get {
			return serialNumber;
		}
	}

	public virtual AlgorithmIdentifier Signature {
		get {
			return signature;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Issuer {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(issuer);
		}
	}

	/// <remarks>Deprecated. Use getValidityObject instead.</remarks>
	public virtual Asn1Sequence Validity {
		get {
			return (Asn1Sequence)validity.ToAsn1Object();
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.Validity ValidityObject {
		get {
			return validity;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Subject {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(subject);
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo SubjectPublicKeyInfo {
		get {
			return subjectPublicKeyInfo;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions Extensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(extensions);
		}
	}

	public virtual DerBitString SignatureValue {
		get {
			return signatureValue;
		}
	}

	/// <remarks>Deprecated. Use DeltaCertificateTool#trimDeltaCertificateDescriptor instead.</remarks>
	public virtual DeltaCertificateDescriptor TrimTo(TbsCertificateStructure baseTbsCertificate, global::Org.BouncyCastle.Asn1.X509.Extensions tbsExtensions) {
		return TrimDeltaCertificateDescriptor(this, baseTbsCertificate, tbsExtensions);
	}

	// NB: This can replace DeltaCertificateTool#trimDeltaCertificateDescriptor once 'trimTo' is removed
	private static DeltaCertificateDescriptor TrimDeltaCertificateDescriptor(DeltaCertificateDescriptor descriptor, TbsCertificateStructure tbsCertificate, global::Org.BouncyCastle.Asn1.X509.Extensions tbsExtensions) {
		DerInteger serialNumber = descriptor.SerialNumber;
		AlgorithmIdentifier signature = descriptor.Signature;
		if (signature != null && signature.Equals(tbsCertificate.Signature)) {
			signature = null;
		}
		X500Name issuer = X500Name.GetInstance(descriptor.Issuer);
		if (issuer != null && issuer.Equals(X500Name.GetInstance(tbsCertificate.Issuer))) {
			issuer = null;
		}
		global::Org.BouncyCastle.Asn1.X509.Validity validity = descriptor.ValidityObject;
		if (validity != null && validity.Equals(tbsCertificate.Validity)) {
			validity = null;
		}
		X500Name subject = X500Name.GetInstance(descriptor.Subject);
		if (subject != null && subject.Equals(X500Name.GetInstance(tbsCertificate.Subject))) {
			subject = null;
		}
		global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo subjectPublicKeyInfo = descriptor.SubjectPublicKeyInfo;
		global::Org.BouncyCastle.Asn1.X509.Extensions extensions = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(descriptor.Extensions);
		if (extensions != null) {
			/*
			 * draft-bonnell-lamps-chameleon-certs-05 4.1:
			 *
			 * [The extensions] field MUST NOT contain any extension:
			 * - which has the same criticality and DER-encoded value as encoded in the Base Certificate,
			 * - whose type does not appear in the Base Certificate, or
			 * - which is of the DCD extension type (recursive Delta Certificates are not permitted).
			 *
			 * [...] The ordering of extensions in [the extensions] field MUST be relative to the ordering of the
			 * extensions as they are encoded in the Delta [recte Base] Certificate.
			 */
			ExtensionsGenerator generator = new ExtensionsGenerator();
			for (Enumeration<object> extEn = tbsExtensions.Oids(); extEn.HasMoreElements(); ) {
				DerObjectIdentifier oid = (DerObjectIdentifier)extEn.NextElement();
				if (Extension.deltaCertificateDescriptor.Equals(oid)) {
					continue;
				}
				Extension deltaExtension = extensions.GetExtension(oid);
				if (deltaExtension != null && !deltaExtension.Equals(tbsExtensions.GetExtension(oid))) {
					generator.AddExtension(deltaExtension);
				}
			}
			extensions = generator.IsEmpty ? null : generator.Generate();
		}
		DerBitString signatureValue = descriptor.SignatureValue;
		return new DeltaCertificateDescriptor(serialNumber, signature, global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(issuer), validity, global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(subject), subjectPublicKeyInfo, global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(extensions), signatureValue);
	}

	private void AddOptional(Asn1EncodableVector v, int tag, bool @explicit, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(new DerTaggedObject(@explicit, tag, obj));
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(8);
		v.Add(serialNumber);
		AddOptional(v, 0, true, signature);
		AddOptional(v, 1, true, issuer);
		// CHOICE
		AddOptional(v, 2, true, validity);
		AddOptional(v, 3, true, subject);
		// CHOICE
		v.Add(subjectPublicKeyInfo);
		AddOptional(v, 4, true, extensions);
		v.Add(signatureValue);
		return new DerSequence(v);
	}
}
