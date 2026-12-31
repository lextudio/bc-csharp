namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>RFC 9763 sec. 3 <c>RelatedCertificate</c> certificate extension value.</summary>
/// <remarks>
/// <code>
/// RelatedCertificate ::= SEQUENCE {
///     hashAlgorithm DigestAlgorithmIdentifier,
///     hashValue     OCTET STRING
/// }
/// </code>
/// The <c>hashValue</c> is the digest of the DER-encoded <c>Certificate</c>
/// structure (TBSCertificate + signatureAlgorithm + signatureValue) of the
/// single related end-entity certificate listed in the matching
/// <c>id-aa-relatedCertRequest</c> attribute of the CSR that produced this
/// certificate (RFC 9763 sec. 3.2).
/// <para>
/// Identified by <see cref="IX509ObjectIdentifiers.id_pe_relatedCert"/> /
/// <see cref="Extension.relatedCertificate"/> (OID 1.3.6.1.5.5.7.1.36). RFC 9763
/// sec. 3.1 says the extension SHOULD NOT be marked critical.</para>
/// </remarks>
public partial class RelatedCertificate : Asn1Encodable {
	private readonly AlgorithmIdentifier hashAlgorithm;

	private readonly Asn1OctetString hashValue;

	public static RelatedCertificate GetInstance(object obj) {
		if (obj is RelatedCertificate) {
			return (RelatedCertificate)obj;
		}
		if (obj != null) {
			return new RelatedCertificate(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public RelatedCertificate(AlgorithmIdentifier hashAlgorithm, Asn1OctetString hashValue) {
		if (hashAlgorithm == null) {
			throw new System.ArgumentNullException(null, "'hashAlgorithm' cannot be null");
		}
		if (hashValue == null) {
			throw new System.ArgumentNullException(null, "'hashValue' cannot be null");
		}
		this.hashAlgorithm = hashAlgorithm;
		this.hashValue = hashValue;
	}

	private RelatedCertificate(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.hashAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		this.hashValue = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
	}

	public virtual AlgorithmIdentifier HashAlgorithm {
		get {
			return hashAlgorithm;
		}
	}

	public virtual Asn1OctetString HashValue {
		get {
			return hashValue;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(hashAlgorithm, hashValue);
	}
}
