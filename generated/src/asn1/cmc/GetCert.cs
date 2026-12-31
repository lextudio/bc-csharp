namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;

/// <summary>
/// <code>
///      id-cmc-getCert OBJECT IDENTIFIER ::= {id-cmc 15}
///
///      GetCert ::= SEQUENCE {
///           issuerName      GeneralName,
///           serialNumber    INTEGER }
/// </code>
/// </summary>
public partial class GetCert : Asn1Encodable {
	private readonly GeneralName issuerName;

	private readonly BigInteger serialNumber;

	private GetCert(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("incorrect sequence size");
		}
		this.issuerName = GeneralName.GetInstance(seq.GetObjectAt(0));
		this.serialNumber = DerInteger.GetInstance(seq.GetObjectAt(1)).Value;
	}

	public GetCert(GeneralName issuerName, BigInteger serialNumber) {
		this.issuerName = issuerName;
		this.serialNumber = serialNumber;
	}

	public static GetCert GetInstance(object o) {
		if (o is GetCert) {
			return (GetCert)o;
		}
		if (o != null) {
			return new GetCert(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual GeneralName IssuerName {
		get {
			return issuerName;
		}
	}

	public virtual BigInteger SerialNumber {
		get {
			return serialNumber;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(issuerName, new DerInteger(serialNumber));
	}
}
