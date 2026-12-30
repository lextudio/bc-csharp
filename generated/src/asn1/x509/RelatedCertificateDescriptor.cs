namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.BCObjectIdentifiers;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/*
 * Descriptor for a related certificate, as defined by
 * draft-ietf-lamps-certdiscovery-04 (A Mechanism for X.509 Certificate Discovery).
 * Carried as the value of an {@link OtherName} (type-id
 * {@link BCObjectIdentifiers#id_on_relatedCertificateDescriptor}) inside the
 * {@code accessLocation} GeneralName of an {@link AccessDescription} whose
 * {@code accessMethod} is
 * {@link BCObjectIdentifiers#id_ad_certDiscovery}, sitting in turn inside
 * the SubjectInfoAccess extension ({@link Extension#subjectInfoAccess}).
 *
 * <pre>
 *     RelatedCertificateDescriptor ::= SEQUENCE {
 *         method               CertDiscoveryMethod,
 *         signatureAlgorithm   [0] AlgorithmIdentifier{SIGNATURE-ALGORITHM, {...}} OPTIONAL,
 *         publicKeyAlgorithm   [1] AlgorithmIdentifier{PUBLIC-KEY, {...}} OPTIONAL,
 *         certHash             [2] RelatedCertificate OPTIONAL
 *     }
 * </pre>
 *
 * The module is defined with EXPLICIT TAGS, so the three optional fields are
 * explicitly tagged. {@code certHash} is the RFC 9763 {@link RelatedCertificate}
 * structure, a hash over the entire Referenced Certificate. The draft requires
 * that none of the optional fields is present when the method is
 * {@code byInclusion}; this class carries what it is given and leaves that
 * rule to the caller.
 */
public partial class RelatedCertificateDescriptor : Asn1Encodable {
	private readonly CertDiscoveryMethod method;

	private readonly AlgorithmIdentifier signatureAlgorithm;

	private readonly AlgorithmIdentifier publicKeyAlgorithm;

	private readonly RelatedCertificate certHash;

	public RelatedCertificateDescriptor(CertDiscoveryMethod method, AlgorithmIdentifier signatureAlgorithm, AlgorithmIdentifier publicKeyAlgorithm, RelatedCertificate certHash) {
		if (method == null) {
			throw new System.ArgumentNullException(null, "'method' cannot be null");
		}
		this.method = method;
		this.signatureAlgorithm = signatureAlgorithm;
		this.publicKeyAlgorithm = publicKeyAlgorithm;
		this.certHash = certHash;
	}

	public RelatedCertificateDescriptor(CertDiscoveryMethod method) : this(method, null, null, null) {
	}

	private RelatedCertificateDescriptor(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("sequence may not be empty");
		}
		this.method = CertDiscoveryMethod.GetInstance(seq.GetObjectAt(0));
		int count = seq.Count;
		int pos = 1;
		AlgorithmIdentifier signatureAlgorithm = null;
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				signatureAlgorithm = AlgorithmIdentifier.GetInstance(tag0, true);
			}
		}
		AlgorithmIdentifier publicKeyAlgorithm = null;
		if (pos < count) {
			Asn1TaggedObject tag1 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 1);
			if (tag1 != null) {
				pos++;
				publicKeyAlgorithm = AlgorithmIdentifier.GetInstance(tag1, true);
			}
		}
		RelatedCertificate certHash = null;
		if (pos < count) {
			Asn1TaggedObject tag2 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 2);
			if (tag2 != null) {
				pos++;
				certHash = RelatedCertificate.GetInstance(Asn1Sequence.GetInstance(tag2, true));
			}
		}
		if (pos != count) {
			throw new System.ArgumentException("unexpected element at position " + pos);
		}
		this.signatureAlgorithm = signatureAlgorithm;
		this.publicKeyAlgorithm = publicKeyAlgorithm;
		this.certHash = certHash;
	}

	public static RelatedCertificateDescriptor GetInstance(object obj) {
		if (obj == null || obj is RelatedCertificateDescriptor) {
			return (RelatedCertificateDescriptor)obj;
		}
		return new RelatedCertificateDescriptor(Asn1Sequence.GetInstance(obj));
	}

	/*
	 * Walk the SubjectInfoAccess extension of the supplied {@link Extensions}
	 * and return every {@link RelatedCertificateDescriptor} it carries (each
	 * AccessDescription whose accessMethod is
	 * {@link BCObjectIdentifiers#id_ad_certDiscovery} and whose accessLocation
	 * is an OtherName of type
	 * {@link BCObjectIdentifiers#id_on_relatedCertificateDescriptor}).
	 *
	 * @return an array, never {@code null}; empty when the extension is
	 *         absent or carries no certificate-discovery descriptors.
	 */
	public static RelatedCertificateDescriptor[] FromExtensions(Extensions extensions) {
		Asn1Encodable extValue = Extensions.GetExtensionParsedValue(extensions, Extension.subjectInfoAccess);
		if (extValue == null) {
			return new RelatedCertificateDescriptor[0];
		}
		AccessDescription[] descriptions = AuthorityInformationAccess.GetInstance(extValue).GetAccessDescriptions();
		List<object> collected = new ArrayList<object>();
		for (int i = 0; i != descriptions.Length; i++) {
			AccessDescription ad = descriptions[i];
			if (!BCObjectIdentifiers.id_ad_certDiscovery.Equals(ad.AccessMethod)) {
				continue;
			}
			GeneralName accessLocation = ad.AccessLocation;
			if (accessLocation == null || accessLocation.TagNo != GeneralName.OtherName) {
				continue;
			}
			OtherName otherName = OtherName.GetInstance(accessLocation.Name);
			if (!BCObjectIdentifiers.id_on_relatedCertificateDescriptor.Equals(otherName.TypeID)) {
				continue;
			}
			collected.Add(GetInstance(otherName.Value));
		}
		return (RelatedCertificateDescriptor[])collected.ToArray(new RelatedCertificateDescriptor[collected.Size()]);
	}

	public virtual CertDiscoveryMethod GetMethod() {
		return method;
	}

	public virtual AlgorithmIdentifier GetSignatureAlgorithm() {
		return signatureAlgorithm;
	}

	public virtual AlgorithmIdentifier GetPublicKeyAlgorithm() {
		return publicKeyAlgorithm;
	}

	/*
	 * Return the RFC 9763 hash of the Referenced Certificate, or {@code null}
	 * if absent.
	 */
	public virtual RelatedCertificate GetCertHash() {
		return certHash;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(method);
		if (signatureAlgorithm != null) {
			v.Add(new DerTaggedObject(true, 0, signatureAlgorithm));
		}
		if (publicKeyAlgorithm != null) {
			v.Add(new DerTaggedObject(true, 1, publicKeyAlgorithm));
		}
		if (certHash != null) {
			v.Add(new DerTaggedObject(true, 2, certHash));
		}
		return new DerSequence(v);
	}
}
