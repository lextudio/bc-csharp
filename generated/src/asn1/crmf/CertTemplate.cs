namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

public partial class CertTemplate : Asn1Encodable {
	private Asn1Sequence seq;

	private DerInteger version;

	private DerInteger serialNumber;

	private AlgorithmIdentifier signingAlg;

	private X500Name issuer;

	private OptionalValidity validity;

	private X500Name subject;

	private SubjectPublicKeyInfo publicKey;

	private DerBitString issuerUID;

	private DerBitString subjectUID;

	private global::Org.BouncyCastle.Asn1.X509.Extensions extensions;

	private CertTemplate(Asn1Sequence seq) {
		this.seq = seq;
		Enumeration<object> en = seq.Objects;
		int lastTagNo = -1;
		while (en.HasMoreElements()) {
			Asn1TaggedObject tObj = Asn1TaggedObject.GetInstance(en.NextElement(), IBerTags.ContextSpecific);
			if (tObj.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tObj.TagNo + "] repeated or out of order");
			}
			lastTagNo = tObj.TagNo;
			switch (tObj.TagNo) {
			case 0:
				version = DerInteger.GetInstance(tObj, false);
				break;
			case 1:
				serialNumber = DerInteger.GetInstance(tObj, false);
				break;
			case 2:
				signingAlg = AlgorithmIdentifier.GetInstance(tObj, false);
				break;
			case 3:
				issuer = X500Name.GetInstance(tObj, true);
				// CHOICE
				break;
			case 4:
				validity = OptionalValidity.GetInstance(Asn1Sequence.GetInstance(tObj, false));
				break;
			case 5:
				subject = X500Name.GetInstance(tObj, true);
				// CHOICE
				break;
			case 6:
				publicKey = SubjectPublicKeyInfo.GetInstance(tObj, false);
				break;
			case 7:
				issuerUID = DerBitString.GetInstance(tObj, false);
				break;
			case 8:
				subjectUID = DerBitString.GetInstance(tObj, false);
				break;
			case 9:
				extensions = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(tObj, false);
				break;
			default:
				throw new System.ArgumentException("unknown tag: " + tObj.TagNo);
			}
		}
	}

	public static CertTemplate GetInstance(object o) {
		if (o is CertTemplate) {
			return (CertTemplate)o;
		}
		else if (o != null) {
			return new CertTemplate(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	/// <summary>Return Version - -1 if not set.</summary>
	/// <returns>Version value.</returns>
	public virtual int Version {
		get {
			if (version != null) {
				return version.IntValueExact;
			}
			return -1;
		}
	}

	public virtual DerInteger SerialNumber {
		get {
			return serialNumber;
		}
	}

	public virtual AlgorithmIdentifier SigningAlg {
		get {
			return signingAlg;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Issuer {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(issuer);
		}
	}

	public virtual OptionalValidity Validity {
		get {
			return validity;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Name Subject {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(subject);
		}
	}

	public virtual SubjectPublicKeyInfo PublicKey {
		get {
			return publicKey;
		}
	}

	public virtual DerBitString IssuerUID {
		get {
			return issuerUID;
		}
	}

	public virtual DerBitString SubjectUID {
		get {
			return subjectUID;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions Extensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(extensions);
		}
	}

	/// <summary>
	/// <code>
	///  CertTemplate ::= SEQUENCE {
	///      version      [0] Version               OPTIONAL,
	///      serialNumber [1] INTEGER               OPTIONAL,
	///      signingAlg   [2] AlgorithmIdentifier   OPTIONAL,
	///      issuer       [3] Name                  OPTIONAL,
	///      validity     [4] OptionalValidity      OPTIONAL,
	///      subject      [5] Name                  OPTIONAL,
	///      publicKey    [6] SubjectPublicKeyInfo  OPTIONAL,
	///      issuerUID    [7] UniqueIdentifier      OPTIONAL,
	///      subjectUID   [8] UniqueIdentifier      OPTIONAL,
	///      extensions   [9] Extensions            OPTIONAL }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return seq;
	}
}
