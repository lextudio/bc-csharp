namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerEnumerated = Org.BouncyCastle.Asn1.DerEnumerated;

/// <summary>ServiceType ::= ENUMERATED { cpd(1), vsd(2), cpkc(3), ccpd(4) }</summary>
public partial class ServiceType : Asn1Encodable {
	/// <summary>Identifier of CPD service (Certify Possession of Data).</summary>
	public static readonly ServiceType Cpd = new ServiceType(1);

	/// <summary>Identifier of VSD service (Verify Signed Document).</summary>
	public static readonly ServiceType Vsd = new ServiceType(2);

	/// <summary>Identifier of VPKC service (Verify Public Key Certificates (also referred to as CPKC)).</summary>
	public static readonly ServiceType Vpkc = new ServiceType(3);

	/// <summary>Identifier of CCPD service (Certify Claim of Possession of Data).</summary>
	public static readonly ServiceType Ccpd = new ServiceType(4);

	private DerEnumerated value;

	public ServiceType(int value) {
		this.value = DerEnumerated.ValueOf(value);
	}

	private ServiceType(DerEnumerated value) {
		this.value = value;
	}

	public static ServiceType GetInstance(object obj) {
		if (obj is ServiceType) {
			return (ServiceType)obj;
		}
		else if (obj != null) {
			return new ServiceType(DerEnumerated.GetInstance(obj));
		}
		return null;
	}

	public static ServiceType GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(DerEnumerated.GetInstance(obj, @explicit));
	}

	public virtual BigInteger Value {
		get {
			return value.Value;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return value;
	}

	public override string ToString() {
		int num = value.IntValueExact;
		return "" + num + (num == Cpd.value.IntValueExact ? "(CPD)" : (num == Vsd.value.IntValueExact ? "(VSD)" : (num == Vpkc.value.IntValueExact ? "(VPKC)" : (num == Ccpd.value.IntValueExact ? "(CCPD)" : "?"))));
	}
}
