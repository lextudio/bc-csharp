namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using AttributeCertificate = Org.BouncyCastle.Asn1.X509.AttributeCertificate;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

/// <summary>CertAnnContent ::= CMPCertificate</summary>
public partial class CertAnnContent : CmpCertificate {
	/// <summary>
	/// Note: the addition of attribute certificates is a BC extension. If you use this constructor they
	/// will be added with a tag value of 1.
	/// </summary>
	/// <remarks>Deprecated. use (type, otherCert) constructor</remarks>
	public CertAnnContent(AttributeCertificate x509v2AttrCert) : base(x509v2AttrCert) {
	}

	public CertAnnContent(int type, Asn1Encodable otherCert) : base(type, otherCert) {
	}

	public CertAnnContent(X509CertificateStructure x509v3PKCert) : base(x509v3PKCert) {
	}

	public static CertAnnContent GetInstance(Asn1TaggedObject ato, bool isExplicit) {
		if (ato != null) {
			if (isExplicit) {
				return GetInstance(ato.ExplicitBaseObject);
			}
			else {
				throw new System.ArgumentException("tag must be explicit");
			}
		}
		return null;
	}

	public static CertAnnContent GetInstance(object o) {
		if (o == null || o is CertAnnContent) {
			return (CertAnnContent)o;
		}
		if (o is CmpCertificate) {
			try {
				return GetInstance(((CmpCertificate)o).GetEncoded());
			}
			catch (System.IO.IOException e) {
				throw new System.ArgumentException(e.Message, e);
			}
		}
		if (o is byte[]) {
			try {
				o = Asn1Object.FromByteArray((byte[])o);
			}
			catch (System.IO.IOException e) {
				throw new System.ArgumentException("Invalid encoding in CertAnnContent");
			}
		}
		if (o is Asn1Sequence) {
			return new CertAnnContent(X509CertificateStructure.GetInstance(o));
		}
		if (o is Asn1TaggedObject) {
			Asn1TaggedObject taggedObject = Asn1TaggedObject.GetContextInstance(o);
			return new CertAnnContent(taggedObject.TagNo, taggedObject.ExplicitBaseObject);
		}
		throw new System.ArgumentException("Invalid object: " + o.GetType().GetName());
	}
}
