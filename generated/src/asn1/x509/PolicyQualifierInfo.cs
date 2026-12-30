namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * Policy qualifiers, used in the X509V3 CertificatePolicies
 * extension.
 *
 * <pre>
 *   PolicyQualifierInfo ::= SEQUENCE {
 *       policyQualifierId  PolicyQualifierId,
 *       qualifier          ANY DEFINED BY policyQualifierId }
 *
 *  PolicyQualifierId ::= OBJECT IDENTIFIER ( id-qt-cps | id-qt-unotice )
 * </pre>
 */
public partial class PolicyQualifierInfo : Asn1Encodable {
	private DerObjectIdentifier policyQualifierId;

	private Asn1Encodable qualifier;

	/*
	 * Creates a new <code>PolicyQualifierInfo</code> instance.
	 *
	 * @param policyQualifierId a <code>PolicyQualifierId</code> value
	 * @param qualifier the qualifier, defined by the above field.
	 */
	public PolicyQualifierInfo(DerObjectIdentifier policyQualifierId, Asn1Encodable qualifier) {
		this.policyQualifierId = policyQualifierId;
		this.qualifier = qualifier;
	}

	/*
	 * Creates a new <code>PolicyQualifierInfo</code> containing a
	 * cPSuri qualifier.
	 *
	 * @param cps the CPS (certification practice statement) uri as a
	 * <code>String</code>.
	 */
	public PolicyQualifierInfo(string cps) {
		policyQualifierId = PolicyQualifierID.IdQtCps;
		qualifier = new DerIA5String(cps);
	}

	/*
	 * Creates a new <code>PolicyQualifierInfo</code> instance.
	 *
	 * @param as <code>PolicyQualifierInfo</code> X509 structure
	 * encoded as an ASN1Sequence.
	 * @deprecated use PolicyQualifierInfo.getInstance()
	 */
	public PolicyQualifierInfo(Asn1Sequence @as) {
		if (@as.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + @as.Count);
		}
		policyQualifierId = DerObjectIdentifier.GetInstance(@as.GetObjectAt(0));
		qualifier = @as.GetObjectAt(1);
	}

	public static PolicyQualifierInfo GetInstance(object obj) {
		if (obj is PolicyQualifierInfo) {
			return (PolicyQualifierInfo)obj;
		}
		else if (obj != null) {
			return new PolicyQualifierInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerObjectIdentifier PolicyQualifierId {
		get {
			return policyQualifierId;
		}
	}

	public virtual Asn1Encodable Qualifier {
		get {
			return qualifier;
		}
	}

	/*
	 * Returns a DER-encodable representation of this instance.
	 *
	 * @return a <code>ASN1Primitive</code> value
	 */
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(policyQualifierId, qualifier);
	}

	public override string ToString() {
		return "PolicyQualifierInfo[" + policyQualifierId + ", " + qualifier + "]";
	}
}
