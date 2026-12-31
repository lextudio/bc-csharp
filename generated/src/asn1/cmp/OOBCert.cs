namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using AttributeCertificate = Org.BouncyCastle.Asn1.X509.AttributeCertificate;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

/// <summary>OOBCert ::= CMPCertificate</summary>
public partial class OobCert : CmpCertificate {
	public OobCert(AttributeCertificate x509v2AttrCert) : base(1, x509v2AttrCert) {
	}

	public OobCert(int type, Asn1Encodable otherCert) : base(type, otherCert) {
	}

	public OobCert(X509CertificateStructure x509v3PKCert) : base(x509v3PKCert) {
	}

	public static OobCert GetInstance(Asn1TaggedObject ato, bool isExplicit) {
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

	public static OobCert GetInstance(object o) {
		if (o == null || o is OobCert) {
			return (OobCert)o;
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
				throw new System.ArgumentException("Invalid encoding in OOBCert");
			}
		}
		if (o is Asn1Sequence) {
			return new OobCert(X509CertificateStructure.GetInstance(o));
		}
		if (o is Asn1TaggedObject) {
			Asn1TaggedObject taggedObject = Asn1TaggedObject.GetContextInstance(o);
			return new OobCert(taggedObject.TagNo, taggedObject.ExplicitBaseObject);
		}
		throw new System.ArgumentException("Invalid object: " + o.GetType().GetName());
	}
}
