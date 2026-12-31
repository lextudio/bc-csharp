namespace Org.BouncyCastle.Asn1.Ess;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IOiwObjectIdentifiers = Org.BouncyCastle.Asn1.Oiw.IOiwObjectIdentifiers;

public partial class EssCertIDv2 : Asn1Encodable {
	private static readonly AlgorithmIdentifier DEFAULT_HASH_ALGORITHM = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha256);

	public static EssCertIDv2 From(EssCertID essCertID) {
		AlgorithmIdentifier hashAlgorithm = new AlgorithmIdentifier(IOiwObjectIdentifiers.IdSha1);
		return new EssCertIDv2(hashAlgorithm, essCertID.CertHashObject, essCertID.IssuerSerial);
	}

	private AlgorithmIdentifier hashAlgorithm;

	private Asn1OctetString certHash;

	private global::Org.BouncyCastle.Asn1.X509.IssuerSerial issuerSerial;

	public static EssCertIDv2 GetInstance(object o) {
		if (o is EssCertIDv2) {
			return (EssCertIDv2)o;
		}
		else if (o != null) {
			return new EssCertIDv2(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private EssCertIDv2(Asn1Sequence seq) {
		if (seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int count = 0;
		if (seq.GetObjectAt(0) is Asn1OctetString) {
			// Default value
			this.hashAlgorithm = DEFAULT_HASH_ALGORITHM;
		}
		else {
			this.hashAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(count++));
		}
		this.certHash = Asn1OctetString.GetInstance(seq.GetObjectAt(count++));
		if (seq.Count > count) {
			this.issuerSerial = global::Org.BouncyCastle.Asn1.X509.IssuerSerial.GetInstance(seq.GetObjectAt(count));
		}
	}

	public EssCertIDv2(byte[] certHash) : this(null, certHash, null) {
	}

	public EssCertIDv2(AlgorithmIdentifier algId, byte[] certHash) : this(algId, certHash, null) {
	}

	public EssCertIDv2(byte[] certHash, global::Org.BouncyCastle.Asn1.X509.IssuerSerial issuerSerial) : this(null, certHash, issuerSerial) {
	}

	public EssCertIDv2(Asn1OctetString certHash, global::Org.BouncyCastle.Asn1.X509.IssuerSerial issuerSerial) : this(null, certHash, issuerSerial) {
	}

	public EssCertIDv2(AlgorithmIdentifier algId, byte[] certHash, global::Org.BouncyCastle.Asn1.X509.IssuerSerial issuerSerial) {
		if (algId == null) {
			algId = DEFAULT_HASH_ALGORITHM;
		}
		this.hashAlgorithm = algId;
		this.certHash = new DerOctetString(Arrays.Clone(certHash));
		this.issuerSerial = issuerSerial;
	}

	public EssCertIDv2(AlgorithmIdentifier hashAlgorithm, Asn1OctetString certHash, global::Org.BouncyCastle.Asn1.X509.IssuerSerial issuerSerial) {
		if (hashAlgorithm == null) {
			hashAlgorithm = DEFAULT_HASH_ALGORITHM;
		}
		if (certHash == null) {
			throw new System.ArgumentNullException(null, "'certHash' cannot be null");
		}
		this.hashAlgorithm = hashAlgorithm;
		this.certHash = certHash;
		this.issuerSerial = issuerSerial;
	}

	public virtual AlgorithmIdentifier HashAlgorithm {
		get {
			return this.hashAlgorithm;
		}
	}

	public virtual Asn1OctetString CertHashObject {
		get {
			return certHash;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString CertHash {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(Arrays.Clone(certHash.Octets));
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.IssuerSerial IssuerSerial {
		get {
			return issuerSerial;
		}
	}

	/// <summary>
	/// <code>
	/// ESSCertIDv2 ::=  SEQUENCE {
	///     hashAlgorithm     AlgorithmIdentifier
	///              DEFAULT {algorithm id-sha256},
	///     certHash          Hash,
	///     issuerSerial      IssuerSerial OPTIONAL
	/// }
	///
	/// Hash ::= OCTET STRING
	///
	/// IssuerSerial ::= SEQUENCE {
	///     issuer         GeneralNames,
	///     serialNumber   CertificateSerialNumber
	/// }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		if (!DEFAULT_HASH_ALGORITHM.Equals(hashAlgorithm)) {
			v.Add(hashAlgorithm);
		}
		v.Add(certHash);
		if (issuerSerial != null) {
			v.Add(issuerSerial);
		}
		return new DerSequence(v);
	}
}
