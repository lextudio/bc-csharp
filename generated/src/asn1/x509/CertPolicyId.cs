namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * CertPolicyId, used in the CertificatePolicies and PolicyMappings
 * X509V3 Extensions.
 *
 * <pre>
 *     CertPolicyId ::= OBJECT IDENTIFIER
 * </pre>
 */
public partial class CertPolicyID : Asn1Encodable {
	private DerObjectIdentifier id;

	private CertPolicyID(DerObjectIdentifier id) {
		this.id = id;
	}

	public static CertPolicyID GetInstance(object o) {
		if (o is CertPolicyID) {
			return (CertPolicyID)o;
		}
		else if (o != null) {
			return new CertPolicyID(DerObjectIdentifier.GetInstance(o));
		}
		return null;
	}

	public virtual string GetId() {
		return id.Id;
	}

	public override Asn1Object ToAsn1Object() {
		return id;
	}
}
