namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using AttributeCertificate = Org.BouncyCastle.Asn1.X509.AttributeCertificate;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

public partial class CmpCertificate : Asn1Encodable, IAsn1Choice {
	private X509CertificateStructure x509v3PKCert;

	private int otherTagValue;

	private Asn1Encodable otherCert;

	/*
	 * Note: the addition of attribute certificates is a BC extension. If you use this constructor they
	 * will be added with a tag value of 1.
	 *
	 * @deprecated use (type, otherCert) constructor
	 */
	public CmpCertificate(AttributeCertificate x509v2AttrCert) : this(1, x509v2AttrCert) {
	}

	/*
	 * Note: the addition of other certificates is a BC extension. If you use this constructor they
	 * will be added with an explicit tag value of type.
	 *
	 * @param type      the type of the certificate (used as a tag value).
	 * @param otherCert the object representing the certificate
	 */
	public CmpCertificate(int type, Asn1Encodable otherCert) {
		this.otherTagValue = type;
		this.otherCert = otherCert;
	}

	public CmpCertificate(X509CertificateStructure x509v3PKCert) {
		if (x509v3PKCert.Version != 3) {
			throw new System.ArgumentException("only version 3 certificates allowed");
		}
		this.x509v3PKCert = x509v3PKCert;
	}

	public static CmpCertificate GetInstance(Asn1TaggedObject ato, bool isExplicit) {
		if (ato != null) {
			if (isExplicit) {
				return GetInstance(ato.GetExplicitBaseObject());
			}
			else {
				throw new System.ArgumentException("tag must be explicit");
			}
		}
		return null;
	}

	public static CmpCertificate GetInstance(object o) {
		if (o == null || o is CmpCertificate) {
			return (CmpCertificate)o;
		}
		if (o is byte[]) {
			try {
				o = Asn1Object.FromByteArray((byte[])o);
			}
			catch (System.IO.IOException e) {
				throw new System.ArgumentException("Invalid encoding in CMPCertificate");
			}
		}
		if (o is Asn1Sequence) {
			return new CmpCertificate(X509CertificateStructure.GetInstance(o));
		}
		if (o is Asn1TaggedObject) {
			Asn1TaggedObject taggedObject = Asn1TaggedObject.GetContextInstance(o);
			return new CmpCertificate(taggedObject.TagNo, taggedObject.GetBaseObject());
		}
		throw new System.ArgumentException("Invalid object: " + o.GetType().GetName());
	}

	public virtual bool IsX509v3PKCert {
		get {
			return x509v3PKCert != null;
		}
	}

	public virtual X509CertificateStructure X509v3PKCert {
		get {
			return x509v3PKCert;
		}
	}

	/*
	 * Return an AttributeCertificate interpretation of otherCert.
	 *
	 * @return an AttributeCertificate
	 * @deprecated use getOtherCert and getOtherTag to make sure message is really what it should be.
	 */
	public virtual AttributeCertificate GetX509v2AttrCert() {
		return AttributeCertificate.GetInstance(otherCert);
	}

	public virtual int OtherCertTag {
		get {
			return otherTagValue;
		}
	}

	public virtual Asn1Encodable OtherCert {
		get {
			return otherCert;
		}
	}

	/*
	 * <pre>
	 * CMPCertificate ::= CHOICE {
	 *            x509v3PKCert    Certificate
	 *            otherCert      [tag] EXPLICIT ANY DEFINED BY tag
	 *  }
	 * </pre>
	 * Note: the addition of the explicit tagging is a BC extension. We apologise for the warped syntax, but hopefully you get the idea.
	 *
	 * @return a basic ASN.1 object representation.
	 */
	public override Asn1Object ToAsn1Object() {
		if (otherCert != null) {
			// explicit following CMP conventions
			return new DerTaggedObject(true, otherTagValue, otherCert);
		}
		return x509v3PKCert.ToAsn1Object();
	}
}
