namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// This class helps to support crossCerfificatePairs in a LDAP directory
/// according RFC 2587
/// </summary>
/// <remarks>
/// <code>
///     crossCertificatePairATTRIBUTE::={
///       WITH SYNTAX   CertificatePair
///       EQUALITY MATCHING RULE certificatePairExactMatch
///       ID joint-iso-ccitt(2) ds(5) attributeType(4) crossCertificatePair(40)}
/// </code>
///
///  The forward elements of the crossCertificatePair attribute of a
/// CA's directory entry shall be used to store all, except self-issued
/// certificates issued to this CA. Optionally, the reverse elements of the
/// crossCertificatePair attribute, of a CA's directory entry may contain a
/// subset of certificates issued by this CA to other CAs. When both the forward
/// and the reverse elements are present in a single attribute value, issuer name
/// in one certificate shall match the subject name in the other and vice versa,
/// and the subject public key in one certificate shall be capable of verifying
/// the digital signature on the other certificate and vice versa.
///
/// When a reverse element is present, the forward element value and the reverse
/// element value need not be stored in the same attribute value; in other words,
/// they can be stored in either a single attribute value or two attribute
/// values.
///
/// <code>
///       CertificatePair ::= SEQUENCE {
///         forward        [0]    Certificate OPTIONAL,
///         reverse        [1]    Certificate OPTIONAL,
///         -- at least one of the pair shall be present -- }
/// </code>
/// </remarks>
public partial class CertificatePair : Asn1Encodable {
	private X509CertificateStructure forward;

	private X509CertificateStructure reverse;

	public static CertificatePair GetInstance(object obj) {
		if (obj == null || obj is CertificatePair) {
			return (CertificatePair)obj;
		}
		if (obj is Asn1Sequence) {
			return new CertificatePair((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Constructor from ASN1Sequence.</summary>
	/// <param name="seq">The ASN.1 sequence.</param>
	/// <remarks>
	/// The sequence is of type CertificatePair:
	/// <code>
	///       CertificatePair ::= SEQUENCE {
	///         forward        [0]    Certificate OPTIONAL,
	///         reverse        [1]    Certificate OPTIONAL,
	///         -- at least one of the pair shall be present -- }
	/// </code>
	/// </remarks>
	private CertificatePair(Asn1Sequence seq) {
		if (seq.Count != 1 && seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.Objects;
		int lastTagNo = -1;
		while (e.HasMoreElements()) {
			Asn1TaggedObject o = Asn1TaggedObject.GetInstance(e.NextElement(), IBerTags.ContextSpecific);
			if (o.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + o.TagNo + "] repeated or out of order");
			}
			lastTagNo = o.TagNo;
			if (o.TagNo == 0) {
				forward = X509CertificateStructure.GetInstance(o, true);
			}
			else if (o.TagNo == 1) {
				reverse = X509CertificateStructure.GetInstance(o, true);
			}
			else {
				throw new System.ArgumentException("Bad tag number: " + o.TagNo);
			}
		}
	}

	/// <summary>Constructor from a given details.</summary>
	/// <param name="forward">Certificates issued to this CA.</param>
	/// <param name="reverse">Certificates issued by this CA to other CAs.</param>
	public CertificatePair(X509CertificateStructure forward, X509CertificateStructure reverse) {
		this.forward = forward;
		this.reverse = reverse;
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <returns>a ASN1Primitive</returns>
	/// <remarks>
	/// Returns:
	/// <code>
	///       CertificatePair ::= SEQUENCE {
	///         forward        [0]    Certificate OPTIONAL,
	///         reverse        [1]    Certificate OPTIONAL,
	///         -- at least one of the pair shall be present -- }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector vec = new Asn1EncodableVector(2);
		if (forward != null) {
			vec.Add(new DerTaggedObject(0, forward));
		}
		if (reverse != null) {
			vec.Add(new DerTaggedObject(1, reverse));
		}
		return new DerSequence(vec);
	}

	/// <returns>Returns the forward.</returns>
	public virtual X509CertificateStructure Forward {
		get {
			return forward;
		}
	}

	/// <returns>Returns the reverse.</returns>
	public virtual X509CertificateStructure Reverse {
		get {
			return reverse;
		}
	}
}
