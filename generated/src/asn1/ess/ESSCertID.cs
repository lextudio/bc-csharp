namespace Org.BouncyCastle.Asn1.Ess;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class EssCertID : Asn1Encodable {
	private Asn1OctetString certHash;

	private global::Org.BouncyCastle.Asn1.X509.IssuerSerial issuerSerial;

	public static EssCertID GetInstance(object o) {
		if (o is EssCertID) {
			return (EssCertID)o;
		}
		else if (o != null) {
			return new EssCertID(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	/// <summary>constructor</summary>
	private EssCertID(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		certHash = Asn1OctetString.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			issuerSerial = global::Org.BouncyCastle.Asn1.X509.IssuerSerial.GetInstance(seq.GetObjectAt(1));
		}
	}

	public EssCertID(byte[] hash) {
		certHash = new DerOctetString(Arrays.Clone(hash));
	}

	public EssCertID(byte[] hash, global::Org.BouncyCastle.Asn1.X509.IssuerSerial issuerSerial) {
		this.certHash = new DerOctetString(Arrays.Clone(hash));
		this.issuerSerial = issuerSerial;
	}

	public EssCertID(Asn1OctetString certHash, global::Org.BouncyCastle.Asn1.X509.IssuerSerial issuerSerial) {
		if (certHash == null) {
			throw new System.ArgumentNullException(null, "'certHash' cannot be null");
		}
		this.certHash = certHash;
		this.issuerSerial = issuerSerial;
	}

	public virtual Asn1OctetString CertHashObject {
		get {
			return certHash;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString CertHash {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(certHash.GetOctets());
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.IssuerSerial IssuerSerial {
		get {
			return issuerSerial;
		}
	}

	/// <summary>
	/// <code>
	/// ESSCertID ::= SEQUENCE {
	///     certHash Hash,
	///     issuerSerial IssuerSerial OPTIONAL }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(certHash);
		if (issuerSerial != null) {
			v.Add(issuerSerial);
		}
		return new DerSequence(v);
	}
}
