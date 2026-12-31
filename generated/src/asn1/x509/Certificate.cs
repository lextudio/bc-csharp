namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>an X509Certificate structure.</summary>
/// <remarks>
/// <code>
///  Certificate ::= SEQUENCE {
///      tbsCertificate          TBSCertificate,
///      signatureAlgorithm      AlgorithmIdentifier,
///      signature               BIT STRING
///  }
/// </code>
/// </remarks>
public partial class X509CertificateStructure : Asn1Encodable {
	internal Asn1Sequence seq;

	internal TbsCertificateStructure tbsCert;

	internal AlgorithmIdentifier sigAlgId;

	internal DerBitString sig;

	public static X509CertificateStructure GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static X509CertificateStructure GetInstance(object obj) {
		if (obj is X509CertificateStructure) {
			return (X509CertificateStructure)obj;
		}
		else if (obj != null) {
			return new X509CertificateStructure(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private X509CertificateStructure(Asn1Sequence seq) {
		this.seq = seq;
		//
		// correct x509 certficate
		//
		if (seq.Count == 3) {
			tbsCert = TbsCertificateStructure.GetInstance(seq.GetObjectAt(0));
			sigAlgId = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
			sig = DerBitString.GetInstance(seq.GetObjectAt(2));

		}
		else {
			throw new System.ArgumentException("sequence wrong size for a certificate");
		}
	}

	public X509CertificateStructure(TbsCertificateStructure tbsCertificate, AlgorithmIdentifier signatureAlgorithm, DerBitString signature) {
		if (tbsCertificate == null) {
			throw new System.ArgumentNullException(null, "'tbsCertificate' cannot be null");
		}
		if (signatureAlgorithm == null) {
			throw new System.ArgumentNullException(null, "'signatureAlgorithm' cannot be null");
		}
		if (signature == null) {
			throw new System.ArgumentNullException(null, "'signature' cannot be null");
		}
		this.tbsCert = tbsCertificate;
		this.sigAlgId = signatureAlgorithm;
		this.sig = signature;
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(tbsCertificate);
		v.Add(signatureAlgorithm);
		v.Add(signature);
		this.seq = new DerSequence(v);
	}

	public virtual TbsCertificateStructure TbsCertificate {
		get {
			return tbsCert;
		}
	}

	public virtual DerInteger VersionNumber {
		get {
			return tbsCert.VersionNumber;
		}
	}

	public virtual int Version {
		get {
			return tbsCert.Version;
		}
	}

	public virtual DerInteger SerialNumber {
		get {
			return tbsCert.SerialNumber;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Issuer {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(X500Name.GetInstance(tbsCert.Issuer));
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.Validity Validity {
		get {
			return tbsCert.Validity;
		}
	}

	public virtual Time StartDate {
		get {
			return tbsCert.StartDate;
		}
	}

	public virtual Time EndDate {
		get {
			return tbsCert.EndDate;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Subject {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(X500Name.GetInstance(tbsCert.Subject));
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo SubjectPublicKeyInfo {
		get {
			return tbsCert.SubjectPublicKeyInfo;
		}
	}

	public virtual DerBitString IssuerUniqueID {
		get {
			return tbsCert.IssuerUniqueID;
		}
	}

	public virtual DerBitString SubjectUniqueID {
		get {
			return tbsCert.SubjectUniqueID;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions Extensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(tbsCert.Extensions));
		}
	}

	public virtual AlgorithmIdentifier SignatureAlgorithm {
		get {
			return sigAlgId;
		}
	}

	public virtual DerBitString Signature {
		get {
			return sig;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return seq;
	}
}
