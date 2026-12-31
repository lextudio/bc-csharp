namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;
using X509Extensions = Org.BouncyCastle.Asn1.X509.X509Extensions;

public partial class CertTemplateBuilder {
	private DerInteger version;

	private DerInteger serialNumber;

	private AlgorithmIdentifier signingAlg;

	private X500Name issuer;

	private OptionalValidity validity;

	private X500Name subject;

	private SubjectPublicKeyInfo publicKey;

	private DerBitString issuerUID;

	private DerBitString subjectUID;

	private Extensions extensions;

	/// <summary>Sets the X.509 version. Note: for X509v3, use 2 here.</summary>
	public virtual CertTemplateBuilder SetVersion(int ver) {
		version = DerInteger.ValueOf(ver);
		return this;
	}

	public virtual CertTemplateBuilder SetSerialNumber(DerInteger ser) {
		serialNumber = ser;
		return this;
	}

	public virtual CertTemplateBuilder SetSigningAlg(AlgorithmIdentifier aid) {
		signingAlg = aid;
		return this;
	}

	public virtual CertTemplateBuilder SetIssuer(global::Org.BouncyCastle.Asn1.X509.X509Name name) {
		X500Name name_ = X500Name.GetInstance(name);
		issuer = name_;
		return this;
	}

	public virtual CertTemplateBuilder SetValidity(OptionalValidity v) {
		validity = v;
		return this;
	}

	public virtual CertTemplateBuilder SetSubject(global::Org.BouncyCastle.Asn1.X509.X509Name name) {
		X500Name name_ = X500Name.GetInstance(name);
		subject = name_;
		return this;
	}

	public virtual CertTemplateBuilder SetPublicKey(SubjectPublicKeyInfo spki) {
		publicKey = spki;
		return this;
	}

	/// <summary>Sets the issuer unique ID (deprecated in X.509v3)</summary>
	public virtual CertTemplateBuilder SetIssuerUID(DerBitString uid) {
		issuerUID = uid;
		return this;
	}

	/// <summary>Sets the subject unique ID (deprecated in X.509v3)</summary>
	public virtual CertTemplateBuilder SetSubjectUID(DerBitString uid) {
		subjectUID = uid;
		return this;
	}

	/// <remarks>Deprecated. use method taking Extensions</remarks>
	public virtual CertTemplateBuilder SetExtensions(X509Extensions extens) {
		return SetExtensions(Extensions.GetInstance(extens));
	}

	public virtual CertTemplateBuilder SetExtensions(Extensions extens) {
		extensions = extens;
		return this;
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
	public virtual CertTemplate Build() {
		Asn1EncodableVector v = new Asn1EncodableVector(10);
		AddOptional(v, 0, false, version);
		AddOptional(v, 1, false, serialNumber);
		AddOptional(v, 2, false, signingAlg);
		AddOptional(v, 3, true, issuer);
		// CHOICE
		AddOptional(v, 4, false, validity);
		AddOptional(v, 5, true, subject);
		// CHOICE
		AddOptional(v, 6, false, publicKey);
		AddOptional(v, 7, false, issuerUID);
		AddOptional(v, 8, false, subjectUID);
		AddOptional(v, 9, false, extensions);
		return CertTemplate.GetInstance(new DerSequence(v));
	}

	private void AddOptional(Asn1EncodableVector v, int tagNo, bool isExplicit, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(new DerTaggedObject(isExplicit, tagNo, obj));
		}
	}
}
