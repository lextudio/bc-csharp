namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>an X509Certificate structure.</summary>
/// <remarks>
/// <code>
///  Certificate ::= SEQUENCE {
///      tbsCertificate          TBSCertificate,
///      signatureAlgorithm      AlgorithmIdentifier,
///      signature               BIT STRING
///  }
/// </code><para>Deprecated. use org.bouncycastle.asn1.x509.Certificate</para>
/// </remarks>
public partial class X509CertificateStructure_ : Asn1Encodable, IX509ObjectIdentifiers, IPkcsObjectIdentifiers {
	internal Asn1Sequence seq;

	internal TbsCertificateStructure_ tbsCert;

	internal AlgorithmIdentifier sigAlgId;

	internal DerBitString sig;

	public static X509CertificateStructure_ GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static X509CertificateStructure_ GetInstance(object obj) {
		if (obj is X509CertificateStructure_) {
			return (X509CertificateStructure_)obj;
		}
		else if (obj != null) {
			return new X509CertificateStructure_(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public X509CertificateStructure_(Asn1Sequence seq) {
		this.seq = seq;
		//
		// correct x509 certficate
		//
		if (seq.Count == 3) {
			tbsCert = TbsCertificateStructure_.GetInstance(seq.GetObjectAt(0));
			sigAlgId = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(1));
			sig = DerBitString.GetInstance(seq.GetObjectAt(2));
		}
		else {
			throw new System.ArgumentException("sequence wrong size for a certificate");
		}
	}

	public virtual TbsCertificateStructure_ TBSCertificate {
		get {
			return tbsCert;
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

	public virtual X500Name Issuer {
		get {
			return tbsCert.Issuer;
		}
	}

	public virtual Validity Validity {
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

	public virtual X500Name Subject {
		get {
			return tbsCert.Subject;
		}
	}

	public virtual SubjectPublicKeyInfo SubjectPublicKeyInfo {
		get {
			return tbsCert.SubjectPublicKeyInfo;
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
