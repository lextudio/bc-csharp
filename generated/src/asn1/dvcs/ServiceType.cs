namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerEnumerated = Org.BouncyCastle.Asn1.DerEnumerated;

/*
 * ServiceType ::= ENUMERATED { cpd(1), vsd(2), cpkc(3), ccpd(4) }
 */
public partial class ServiceType : Asn1Encodable {
	/*
	 * Identifier of CPD service (Certify Possession of Data).
	 */
	public static readonly ServiceType CPD = new ServiceType(1);

	/*
	 * Identifier of VSD service (Verify Signed Document).
	 */
	public static readonly ServiceType VSD = new ServiceType(2);

	/*
	 * Identifier of VPKC service (Verify Public Key Certificates (also referred to as CPKC)).
	 */
	public static readonly ServiceType VPKC = new ServiceType(3);

	/*
	 * Identifier of CCPD service (Certify Claim of Possession of Data).
	 */
	public static readonly ServiceType CCPD = new ServiceType(4);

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

	public virtual BigInteger GetValue() {
		return value.Value;
	}

	public override Asn1Object ToAsn1Object() {
		return value;
	}

	public override string ToString() {
		int num = value.IntValueExact;
		return "" + num + (num == CPD.value.IntValueExact ? "(CPD)" : (num == VSD.value.IntValueExact ? "(VSD)" : (num == VPKC.value.IntValueExact ? "(VPKC)" : (num == CCPD.value.IntValueExact ? "(CCPD)" : "?"))));
	}
}
