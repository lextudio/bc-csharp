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

public partial class AttributeCertificateInfo : Asn1Encodable {
	private DerInteger version;

	private global::Org.BouncyCastle.Asn1.X509.Holder holder;

	private AttCertIssuer issuer;

	private AlgorithmIdentifier signature;

	private DerInteger serialNumber;

	private AttCertValidityPeriod attrCertValidityPeriod;

	private Asn1Sequence attributes;

	private DerBitString issuerUniqueID;

	private global::Org.BouncyCastle.Asn1.X509.Extensions extensions;

	public static AttributeCertificateInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static AttributeCertificateInfo GetInstance(object obj) {
		if (obj is AttributeCertificateInfo) {
			return (AttributeCertificateInfo)obj;
		}
		else if (obj != null) {
			return new AttributeCertificateInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private AttributeCertificateInfo(Asn1Sequence seq) {
		if (seq.Count < 6 || seq.Count > 9) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int start;
		if (seq.GetObjectAt(0) is DerInteger) {
			this.version = DerInteger.GetInstance(seq.GetObjectAt(0));
			start = 1;
		}
		else {
			this.version = DerInteger.Zero;
			start = 0;
		}
		this.holder = global::Org.BouncyCastle.Asn1.X509.Holder.GetInstance(seq.GetObjectAt(start));
		this.issuer = AttCertIssuer.GetInstance(seq.GetObjectAt(start + 1));
		// RFC 3281 sec. 4.2.3: the attribute certificate issuer MUST identify
		// the issuer; an empty AttCertIssuer is not a valid identifier.
		if (IsEmptyIssuer(this.issuer)) {
			throw new System.ArgumentException("attribute certificate issuer is empty");
		}
		this.signature = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(start + 2));
		this.serialNumber = DerInteger.GetInstance(seq.GetObjectAt(start + 3));
		this.attrCertValidityPeriod = AttCertValidityPeriod.GetInstance(seq.GetObjectAt(start + 4));
		this.attributes = Asn1Sequence.GetInstance(seq.GetObjectAt(start + 5));
		// issuerUniqueID then extensions, each optional, in that order
		int i = start + 6;
		int count = seq.Count;
		if (i < count && seq.GetObjectAt(i) is DerBitString) {
			this.issuerUniqueID = DerBitString.GetInstance(seq.GetObjectAt(i++));
		}
		if (i < count) {
			Asn1Encodable obj = seq.GetObjectAt(i);
			if (obj is Asn1Sequence || obj is global::Org.BouncyCastle.Asn1.X509.Extensions) {
				this.extensions = global::Org.BouncyCastle.Asn1.X509.Extensions.GetInstance(obj);
				i++;
			}
		}
		if (i != count) {
			throw new System.ArgumentException("unexpected element at position " + i);
		}
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.Holder Holder {
		get {
			return holder;
		}
	}

	public virtual AttCertIssuer Issuer {
		get {
			return issuer;
		}
	}

	public virtual AlgorithmIdentifier Signature {
		get {
			return signature;
		}
	}

	public virtual DerInteger SerialNumber {
		get {
			return serialNumber;
		}
	}

	public virtual AttCertValidityPeriod AttrCertValidityPeriod {
		get {
			return attrCertValidityPeriod;
		}
	}

	public virtual Asn1Sequence Attributes {
		get {
			return attributes;
		}
	}

	public virtual DerBitString IssuerUniqueID {
		get {
			return issuerUniqueID;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions Extensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(extensions);
		}
	}

	/// <summary>
	/// Return true when the AttCertIssuer carries no identifying information:
	/// an empty v1 GeneralNames sequence, or a v2 V2Form whose issuerName,
	/// baseCertificateID and objectDigestInfo are all absent (or whose
	/// issuerName, when present, is itself empty).
	/// </summary>
	internal static bool IsEmptyIssuer(AttCertIssuer issuer) {
		Asn1Encodable inner = issuer.Issuer;
		if (inner is GeneralNames) {
			return ((GeneralNames)inner).Names.Length == 0;
		}
		if (inner is V2Form) {
			V2Form v2 = (V2Form)inner;
			GeneralNames issuerName = v2.IssuerName;
			if (issuerName != null) {
				return issuerName.Names.Length == 0;
			}
			return v2.BaseCertificateID == null && v2.ObjectDigestInfo == null;
		}
		return false;
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  AttributeCertificateInfo ::= SEQUENCE {
	///       version              AttCertVersion -- version is v2,
	///       holder               Holder,
	///       issuer               AttCertIssuer,
	///       signature            AlgorithmIdentifier,
	///       serialNumber         CertificateSerialNumber,
	///       attrCertValidityPeriod   AttCertValidityPeriod,
	///       attributes           SEQUENCE OF Attribute,
	///       issuerUniqueID       UniqueIdentifier OPTIONAL,
	///       extensions           Extensions OPTIONAL
	///  }
	///
	///  AttCertVersion ::= INTEGER { v2(1) }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(9);
		if (!version.HasValue(0)) {
			v.Add(version);
		}
		v.Add(holder);
		v.Add(issuer);
		v.Add(signature);
		v.Add(serialNumber);
		v.Add(attrCertValidityPeriod);
		v.Add(attributes);
		if (issuerUniqueID != null) {
			v.Add(issuerUniqueID);
		}
		if (extensions != null) {
			v.Add(extensions);
		}
		return new DerSequence(v);
	}
}
