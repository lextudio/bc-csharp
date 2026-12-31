namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

public partial class IssuerSerial : Asn1Encodable {
	internal GeneralNames issuer;

	internal DerInteger serial;

	internal DerBitString issuerUID;

	public static IssuerSerial GetInstance(object obj) {
		if (obj is IssuerSerial) {
			return (IssuerSerial)obj;
		}
		if (obj != null) {
			return new IssuerSerial(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static IssuerSerial GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	private IssuerSerial(Asn1Sequence seq) {
		if (seq.Count != 2 && seq.Count != 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		issuer = GeneralNames.GetInstance(seq.GetObjectAt(0));
		serial = DerInteger.GetInstance(seq.GetObjectAt(1));
		if (seq.Count == 3) {
			issuerUID = DerBitString.GetInstance(seq.GetObjectAt(2));
		}
	}

	public IssuerSerial(global::Org.BouncyCastle.Asn1.X509.X509Name issuer, global::Org.BouncyCastle.Asn1.DerInteger serial) : this(new GeneralNames(new GeneralName(X500Name.GetInstance(issuer))), new DerInteger(Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(serial))) {
		X500Name issuer_ = X500Name.GetInstance(issuer);
		BigInteger serial_ = Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(serial);
	}

	public IssuerSerial(GeneralNames issuer, BigInteger serial) : this(issuer, new DerInteger(serial)) {
	}

	public IssuerSerial(GeneralNames issuer, DerInteger serial) {
		this.issuer = issuer;
		this.serial = serial;
	}

	public virtual GeneralNames Issuer {
		get {
			return issuer;
		}
	}

	public virtual DerInteger Serial {
		get {
			return serial;
		}
	}

	public virtual DerBitString IssuerUid {
		get {
			return issuerUID;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  IssuerSerial  ::=  SEQUENCE {
	///       issuer         GeneralNames,
	///       serial         CertificateSerialNumber,
	///       issuerUID      UniqueIdentifier OPTIONAL
	///  }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(issuer);
		v.Add(serial);
		if (issuerUID != null) {
			v.Add(issuerUID);
		}
		return new DerSequence(v);
	}
}
