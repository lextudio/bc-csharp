namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using EncryptedKey = Org.BouncyCastle.Asn1.Crmf.EncryptedKey;
using EncryptedValue = Org.BouncyCastle.Asn1.Crmf.EncryptedValue;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// CertOrEncCert ::= CHOICE {
/// certificate     [0] CMPCertificate,
/// encryptedCert   [1] EncryptedKey
/// }
/// </summary>
public partial class CertOrEncCert : Asn1Encodable, IAsn1Choice {
	private CmpCertificate certificate;

	private EncryptedKey encryptedCert;

	private CertOrEncCert(Asn1TaggedObject tagged) {
		if (tagged.HasContextTag(0)) {
			certificate = CmpCertificate.GetInstance(tagged.ExplicitBaseObject);
		}
		else if (tagged.HasContextTag(1)) {
			encryptedCert = EncryptedKey.GetInstance(tagged.ExplicitBaseObject);
		}
		else {
			throw new System.ArgumentException("unknown tag: " + Asn1Utilities.GetTagText(tagged));
		}
	}

	public CertOrEncCert(CmpCertificate certificate) {
		if (certificate == null) {
			throw new System.ArgumentException("'certificate' cannot be null");
		}
		this.certificate = certificate;
	}

	public CertOrEncCert(EncryptedValue encryptedValue) {
		if (encryptedValue == null) {
			throw new System.ArgumentException("'encryptedCert' cannot be null");
		}
		this.encryptedCert = new EncryptedKey(encryptedValue);
	}

	public CertOrEncCert(EncryptedKey encryptedKey) {
		if (encryptedKey == null) {
			throw new System.ArgumentException("'encryptedCert' cannot be null");
		}
		this.encryptedCert = encryptedKey;
	}

	public static CertOrEncCert GetInstance(object o) {
		if (o is CertOrEncCert) {
			return (CertOrEncCert)o;
		}
		if (o is Asn1TaggedObject) {
			return new CertOrEncCert(Asn1TaggedObject.GetContextInstance(o));
		}
		return null;
	}

	public virtual bool HasEncryptedCertificate {
		get {
			return encryptedCert != null;
		}
	}

	public virtual CmpCertificate Certificate {
		get {
			return certificate;
		}
	}

	public virtual EncryptedKey EncryptedCert {
		get {
			return encryptedCert;
		}
	}

	/// <summary>
	/// <code>
	/// CertOrEncCert ::= CHOICE {
	///                      certificate     [0] CMPCertificate,
	///                      encryptedCert   [1] EncryptedKey
	///           }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		if (certificate != null) {
			return new DerTaggedObject(true, 0, certificate);
		}
		return new DerTaggedObject(true, 1, encryptedCert);
	}
}
