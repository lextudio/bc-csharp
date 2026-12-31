namespace Org.BouncyCastle.Asn1.IsisMtt.Ocsp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// ISIS-MTT PROFILE: The responder may include this extension in a response to
/// send the hash of the requested certificate to the responder. This hash is
/// cryptographically bound to the certificate and serves as evidence that the
/// certificate is known to the responder (i.e. it has been issued and is present
/// in the directory). Hence, this extension is a means to provide a positive
/// statement of availability as described in T8.[8]. As explained in T13.[1],
/// clients may rely on this information to be able to validate signatures after
/// the expiry of the corresponding certificate. Hence, clients MUST support this
/// extension. If a positive statement of availability is to be delivered, this
/// extension syntax and OID MUST be used.
/// </summary>
/// <remarks>
/// <code>
///     CertHash ::= SEQUENCE {
///       hashAlgorithm AlgorithmIdentifier,
///       certificateHash OCTET STRING
///     }
/// </code>
/// </remarks>
public partial class CertHash : Asn1Encodable {
	private AlgorithmIdentifier hashAlgorithm;

	private byte[] certificateHash;

	public static CertHash GetInstance(object obj) {
		if (obj == null || obj is CertHash) {
			return (CertHash)obj;
		}
		if (obj is Asn1Sequence) {
			return new CertHash((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Constructor from ASN1Sequence.</summary>
	/// <param name="seq">The ASN.1 sequence.</param>
	/// <remarks>
	/// The sequence is of type CertHash:
	/// <code>
	///     CertHash ::= SEQUENCE {
	///       hashAlgorithm AlgorithmIdentifier,
	///       certificateHash OCTET STRING
	///     }
	/// </code>
	/// </remarks>
	private CertHash(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		hashAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		certificateHash = Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets();
	}

	/// <summary>Constructor from a given details.</summary>
	/// <param name="hashAlgorithm">The hash algorithm identifier.</param>
	/// <param name="certificateHash">The hash of the whole DER encoding of the certificate.</param>
	public CertHash(AlgorithmIdentifier hashAlgorithm, byte[] certificateHash) {
		this.hashAlgorithm = hashAlgorithm;
		this.certificateHash = new byte[certificateHash.Length];
		JavaSystem.Arraycopy(certificateHash, 0, this.certificateHash, 0, certificateHash.Length);
	}

	public virtual AlgorithmIdentifier HashAlgorithm {
		get {
			return hashAlgorithm;
		}
	}

	public virtual byte[] CertificateHash {
		get {
			return Arrays.Clone(certificateHash);
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <returns>a DERObject</returns>
	/// <remarks>
	/// Returns:
	/// <code>
	///     CertHash ::= SEQUENCE {
	///       hashAlgorithm AlgorithmIdentifier,
	///       certificateHash OCTET STRING
	///     }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(hashAlgorithm, new DerOctetString(certificateHash));
	}
}
