namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class CertID : Asn1Encodable {
	internal AlgorithmIdentifier hashAlgorithm;

	internal Asn1OctetString issuerNameHash;

	internal Asn1OctetString issuerKeyHash;

	internal DerInteger serialNumber;

	public CertID(AlgorithmIdentifier hashAlgorithm, Asn1OctetString issuerNameHash, Asn1OctetString issuerKeyHash, DerInteger serialNumber) {
		this.hashAlgorithm = hashAlgorithm;
		this.issuerNameHash = issuerNameHash;
		this.issuerKeyHash = issuerKeyHash;
		this.serialNumber = serialNumber;
	}

	private CertID(Asn1Sequence seq) {
		if (seq.Count != 4) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		hashAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		issuerNameHash = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
		issuerKeyHash = Asn1OctetString.GetInstance(seq.GetObjectAt(2));
		serialNumber = DerInteger.GetInstance(seq.GetObjectAt(3));
	}

	public static CertID GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static CertID GetInstance(object obj) {
		if (obj is CertID) {
			return (CertID)obj;
		}
		else if (obj != null) {
			return new CertID(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual AlgorithmIdentifier HashAlgorithm {
		get {
			return hashAlgorithm;
		}
	}

	public virtual Asn1OctetString IssuerNameHash {
		get {
			return issuerNameHash;
		}
	}

	public virtual Asn1OctetString IssuerKeyHash {
		get {
			return issuerKeyHash;
		}
	}

	public virtual DerInteger SerialNumber {
		get {
			return serialNumber;
		}
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o is Asn1Encodable) {
			try {
				CertID other = GetInstance(o);
				if (!this.hashAlgorithm.Algorithm.Equals(other.hashAlgorithm.Algorithm)) {
					return false;
				}
				if (!IsEqual(this.hashAlgorithm.Parameters, other.hashAlgorithm.Parameters)) {
					return false;
				}
				return issuerNameHash.Equals(other.issuerNameHash) && issuerKeyHash.Equals(other.issuerKeyHash) && serialNumber.Equals(other.serialNumber);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				return false;
			}
		}
		return false;
	}

	public override int GetHashCode() {
		Asn1Encodable @params = hashAlgorithm.Parameters;
		int hashCode = (@params == null || DerNull.Instance.Equals(@params)) ? 0 : @params.GetHashCode();
		return hashCode + 7 * (hashAlgorithm.Algorithm.GetHashCode() + 7 * (issuerNameHash.GetHashCode() + 7 * (issuerKeyHash.GetHashCode() + 7 * serialNumber.GetHashCode())));
	}

	private bool IsEqual(Asn1Encodable a, Asn1Encodable b) {
		if (a == b) {
			return true;
		}
		if (a == null) {
			return DerNull.Instance.Equals(b);
		}
		else {
			if (DerNull.Instance.Equals(a) && b == null) {
				return true;
			}
			return a.Equals(b);
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// CertID          ::=     SEQUENCE {
	///     hashAlgorithm       AlgorithmIdentifier,
	///     issuerNameHash      OCTET STRING, -- Hash of Issuer's DN
	///     issuerKeyHash       OCTET STRING, -- Hash of Issuers public key
	///     serialNumber        CertificateSerialNumber }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(hashAlgorithm);
		v.Add(issuerNameHash);
		v.Add(issuerKeyHash);
		v.Add(serialNumber);
		return new DerSequence(v);
	}
}
