namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;

public partial class CertId : Asn1Encodable {
	private GeneralName issuer;

	private DerInteger serialNumber;

	private CertId(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		issuer = GeneralName.GetInstance(seq.GetObjectAt(0));
		serialNumber = DerInteger.GetInstance(seq.GetObjectAt(1));
	}

	public CertId(GeneralName issuer, BigInteger serialNumber) : this(issuer, new DerInteger(serialNumber)) {
	}

	public CertId(GeneralName issuer, DerInteger serialNumber) {
		this.issuer = issuer;
		this.serialNumber = serialNumber;
	}

	public static CertId GetInstance(object o) {
		if (o is CertId) {
			return (CertId)o;
		}
		if (o != null) {
			return new CertId(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public static CertId GetInstance(Asn1TaggedObject obj, bool isExplicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, isExplicit));
	}

	public virtual GeneralName Issuer {
		get {
			return issuer;
		}
	}

	public virtual DerInteger SerialNumber {
		get {
			return serialNumber;
		}
	}

	/// <summary>
	/// <code>
	/// CertId ::= SEQUENCE {
	///                 issuer           GeneralName,
	///                 serialNumber     INTEGER }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(issuer, serialNumber);
	}
}
