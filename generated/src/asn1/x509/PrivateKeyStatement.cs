namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IssuerAndSerialNumber = Org.BouncyCastle.Asn1.Pkcs.IssuerAndSerialNumber;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// <code>
/// PrivateKeyStatement ::= SEQUENCE {
///       signer  IssuerAndSerialNumber,
///       cert    Certificate OPTIONAL }
/// </code>
/// </summary>
/// <remarks>Deprecated. use PrivateKeyPossessionStatement</remarks>
public partial class PrivateKeyStatement : Asn1Encodable {
	private readonly IssuerAndSerialNumber signer;

	private readonly X509CertificateStructure cert;

	public static PrivateKeyStatement GetInstance(object obj) {
		if (obj is PrivateKeyStatement) {
			return (PrivateKeyStatement)obj;
		}
		if (obj != null) {
			return new PrivateKeyStatement(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private PrivateKeyStatement(Asn1Sequence seq) {
		if (seq.Count == 1) {
			this.signer = IssuerAndSerialNumber.GetInstance(seq.GetObjectAt(0));
			this.cert = null;
		}
		else if (seq.Count == 2) {
			this.signer = IssuerAndSerialNumber.GetInstance(seq.GetObjectAt(0));
			this.cert = X509CertificateStructure.GetInstance(seq.GetObjectAt(1));
		}
		else {
			throw new System.ArgumentException("unknown sequence in PrivateKeyStatement");
		}
	}

	public PrivateKeyStatement(IssuerAndSerialNumber signer) {
		this.signer = signer;
		this.cert = null;
	}

	public PrivateKeyStatement(X509CertificateStructure cert) {
		this.signer = new IssuerAndSerialNumber(global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(X500Name.GetInstance(cert.Issuer)), cert.SerialNumber.Value);
		this.cert = cert;
	}

	public virtual IssuerAndSerialNumber Signer {
		get {
			return signer;
		}
	}

	public virtual X509CertificateStructure Cert {
		get {
			return cert;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(signer);
		if (cert != null) {
			v.Add(cert);
		}
		return new DerSequence(v);
	}
}
