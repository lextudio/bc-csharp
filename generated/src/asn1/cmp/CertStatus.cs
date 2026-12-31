namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// CertStatus ::= SEQUENCE {
/// certHash    OCTET STRING,
/// certReqId   INTEGER,
/// statusInfo  PKIStatusInfo OPTIONAL,
/// hashAlg [0] AlgorithmIdentifier{DIGEST-ALGORITHM, {...}}
/// OPTIONAL
/// }
/// </summary>
public partial class CertStatus : Asn1Encodable {
	private readonly Asn1OctetString certHash;

	private readonly DerInteger certReqId;

	private readonly PkiStatusInfo statusInfo;

	private readonly AlgorithmIdentifier hashAlg;

	private CertStatus(Asn1Sequence seq) {
		if (seq.Count < 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		this.certHash = Asn1OctetString.GetInstance(seq.GetObjectAt(0));
		this.certReqId = DerInteger.GetInstance(seq.GetObjectAt(1));
		int count = seq.Count;
		int pos = 2;
		// statusInfo PKIStatusInfo OPTIONAL, then hashAlg [0] OPTIONAL
		PkiStatusInfo statusInfo = null;
		if (pos < count && seq.GetObjectAt(pos).ToAsn1Object() is Asn1Sequence) {
			statusInfo = PkiStatusInfo.GetInstance(seq.GetObjectAt(pos++));
		}
		AlgorithmIdentifier hashAlg = null;
		if (pos < count) {
			hashAlg = AlgorithmIdentifier.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(pos++), IBerTags.ContextSpecific, 0), true);
		}
		if (pos != count) {
			throw new System.ArgumentException("unexpected element at position " + pos);
		}
		this.statusInfo = statusInfo;
		this.hashAlg = hashAlg;
	}

	public CertStatus(byte[] certHash, BigInteger certReqId) : this(certHash, new DerInteger(certReqId)) {
	}

	public CertStatus(byte[] certHash, DerInteger certReqId) {
		this.certHash = new DerOctetString(certHash);
		this.certReqId = certReqId;
		this.statusInfo = null;
		this.hashAlg = null;
	}

	public CertStatus(byte[] certHash, BigInteger certReqId, PkiStatusInfo statusInfo) {
		this.certHash = new DerOctetString(certHash);
		this.certReqId = new DerInteger(certReqId);
		this.statusInfo = statusInfo;
		this.hashAlg = null;
	}

	public CertStatus(byte[] certHash, BigInteger certReqId, PkiStatusInfo statusInfo, AlgorithmIdentifier hashAlg) {
		this.certHash = new DerOctetString(certHash);
		this.certReqId = new DerInteger(certReqId);
		this.statusInfo = statusInfo;
		this.hashAlg = hashAlg;
	}

	public static CertStatus GetInstance(object o) {
		if (o is CertStatus) {
			return (CertStatus)o;
		}
		if (o != null) {
			return new CertStatus(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual Asn1OctetString CertHash {
		get {
			return certHash;
		}
	}

	public virtual DerInteger CertReqID {
		get {
			return certReqId;
		}
	}

	public virtual PkiStatusInfo StatusInfo {
		get {
			return statusInfo;
		}
	}

	public virtual AlgorithmIdentifier HashAlg {
		get {
			return hashAlg;
		}
	}

	/// <summary>
	/// <code>
	///  CertStatus ::= SEQUENCE {
	///     certHash    OCTET STRING,
	///     certReqId   INTEGER,
	///     statusInfo  PKIStatusInfo OPTIONAL,
	///     hashAlg [0] AlgorithmIdentifier{DIGEST-ALGORITHM, {...}} OPTIONAL
	///   }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(certHash);
		v.Add(certReqId);
		if (statusInfo != null) {
			v.Add(statusInfo);
		}
		if (hashAlg != null) {
			v.Add(new DerTaggedObject(true, 0, hashAlg));
		}
		return new DerSequence(v);
	}
}
