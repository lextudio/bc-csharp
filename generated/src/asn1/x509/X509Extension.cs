namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * an object for the elements in the X.509 V3 extension block.
 * @deprecated use Extension
 */
public partial class X509Extension {
	/*
	 * Subject Directory Attributes
	 */
	public static readonly DerObjectIdentifier subjectDirectoryAttributes = new DerObjectIdentifier("2.5.29.9");

	/*
	 * Subject Key Identifier
	 */
	public static readonly DerObjectIdentifier subjectKeyIdentifier = new DerObjectIdentifier("2.5.29.14");

	/*
	 * Key Usage
	 */
	public static readonly DerObjectIdentifier keyUsage = new DerObjectIdentifier("2.5.29.15");

	/*
	 * Private Key Usage Period
	 */
	public static readonly DerObjectIdentifier privateKeyUsagePeriod = new DerObjectIdentifier("2.5.29.16");

	/*
	 * Subject Alternative Name
	 */
	public static readonly DerObjectIdentifier subjectAlternativeName = new DerObjectIdentifier("2.5.29.17");

	/*
	 * Issuer Alternative Name
	 */
	public static readonly DerObjectIdentifier issuerAlternativeName = new DerObjectIdentifier("2.5.29.18");

	/*
	 * Basic Constraints
	 */
	public static readonly DerObjectIdentifier basicConstraints = new DerObjectIdentifier("2.5.29.19");

	/*
	 * CRL Number
	 */
	public static readonly DerObjectIdentifier cRLNumber = new DerObjectIdentifier("2.5.29.20");

	/*
	 * Reason code
	 */
	public static readonly DerObjectIdentifier reasonCode = new DerObjectIdentifier("2.5.29.21");

	/*
	 * Hold Instruction Code
	 */
	public static readonly DerObjectIdentifier instructionCode = new DerObjectIdentifier("2.5.29.23");

	/*
	 * Invalidity Date
	 */
	public static readonly DerObjectIdentifier invalidityDate = new DerObjectIdentifier("2.5.29.24");

	/*
	 * Delta CRL indicator
	 */
	public static readonly DerObjectIdentifier deltaCRLIndicator = new DerObjectIdentifier("2.5.29.27");

	/*
	 * Issuing Distribution Point
	 */
	public static readonly DerObjectIdentifier issuingDistributionPoint = new DerObjectIdentifier("2.5.29.28");

	/*
	 * Certificate Issuer
	 */
	public static readonly DerObjectIdentifier certificateIssuer = new DerObjectIdentifier("2.5.29.29");

	/*
	 * Name Constraints
	 */
	public static readonly DerObjectIdentifier nameConstraints = new DerObjectIdentifier("2.5.29.30");

	/*
	 * CRL Distribution Points
	 */
	public static readonly DerObjectIdentifier cRLDistributionPoints = new DerObjectIdentifier("2.5.29.31");

	/*
	 * Certificate Policies
	 */
	public static readonly DerObjectIdentifier certificatePolicies = new DerObjectIdentifier("2.5.29.32");

	/*
	 * Policy Mappings
	 */
	public static readonly DerObjectIdentifier policyMappings = new DerObjectIdentifier("2.5.29.33");

	/*
	 * Authority Key Identifier
	 */
	public static readonly DerObjectIdentifier authorityKeyIdentifier = new DerObjectIdentifier("2.5.29.35");

	/*
	 * Policy Constraints
	 */
	public static readonly DerObjectIdentifier policyConstraints = new DerObjectIdentifier("2.5.29.36");

	/*
	 * Extended Key Usage
	 */
	public static readonly DerObjectIdentifier extendedKeyUsage = new DerObjectIdentifier("2.5.29.37");

	/*
	 * Freshest CRL
	 */
	public static readonly DerObjectIdentifier freshestCRL = new DerObjectIdentifier("2.5.29.46");

	/*
	 * Inhibit Any Policy
	 */
	public static readonly DerObjectIdentifier inhibitAnyPolicy = new DerObjectIdentifier("2.5.29.54");

	/*
	 * Authority Info Access
	 */
	public static readonly DerObjectIdentifier authorityInfoAccess = new DerObjectIdentifier("1.3.6.1.5.5.7.1.1");

	/*
	 * Subject Info Access
	 */
	public static readonly DerObjectIdentifier subjectInfoAccess = new DerObjectIdentifier("1.3.6.1.5.5.7.1.11");

	/*
	 * Logo Type
	 */
	public static readonly DerObjectIdentifier logoType = new DerObjectIdentifier("1.3.6.1.5.5.7.1.12");

	/*
	 * BiometricInfo
	 */
	public static readonly DerObjectIdentifier biometricInfo = new DerObjectIdentifier("1.3.6.1.5.5.7.1.2");

	/*
	 * QCStatements
	 */
	public static readonly DerObjectIdentifier qCStatements = new DerObjectIdentifier("1.3.6.1.5.5.7.1.3");

	/*
	 * Audit identity extension in attribute certificates.
	 */
	public static readonly DerObjectIdentifier auditIdentity = new DerObjectIdentifier("1.3.6.1.5.5.7.1.4");

	/*
	 * id-rdna-trustAnchorID, the RDN attribute carrying a trust anchor ID, defined by Section 4.1 of
	 * <a href="https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/">draft-ietf-tls-trust-anchor-ids</a> and used by
	 * <a href="https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/">Merkle Tree Certificates</a>:
	 * 1.3.6.1.5.5.7.25.3
	 */
	public static readonly DerObjectIdentifier id_rdna_trustAnchorID = new DerObjectIdentifier("1.3.6.1.5.5.7.25.3");

	/*
	 * NoRevAvail extension in attribute certificates.
	 */
	public static readonly DerObjectIdentifier noRevAvail = new DerObjectIdentifier("2.5.29.56");

	/*
	 * TargetInformation extension in attribute certificates.
	 */
	public static readonly DerObjectIdentifier targetInformation = new DerObjectIdentifier("2.5.29.55");

	internal bool critical;

	internal Asn1OctetString value;

	public X509Extension(DerBoolean critical, Asn1OctetString value) {
		this.critical = critical.IsTrue;
		this.value = value;
	}

	public X509Extension(bool critical, Asn1OctetString value) {
		this.critical = critical;
		this.value = value;
	}

	public virtual bool IsCritical {
		get {
			return critical;
		}
	}

	public virtual Asn1OctetString Value {
		get {
			return value;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1Object GetParsedValue() {
		return (global::Org.BouncyCastle.Asn1.Asn1Object)(ConvertValueToObject(this));
	}

	public override int GetHashCode() {
		if (this.IsCritical) {
			return this.Value.GetHashCode();
		}
		return ~this.Value.GetHashCode();
	}

	public override bool Equals(object o) {
		if (!(o is X509Extension)) {
			return false;
		}
		X509Extension other = (X509Extension)o;
		return other.Value.Equals(this.Value) && (other.IsCritical == this.IsCritical);
	}

	/*
	 * Convert the value of the passed in extension to an object
	 * @param ext the extension to parse
	 * @return the object the value string contains
	 * @throws IllegalArgumentException if conversion is not possible
	 */
	public static Asn1Object ConvertValueToObject(X509Extension ext) {
		try {
			return Asn1Object.FromByteArray(ext.Value.GetOctets());
		}
		catch (System.IO.IOException e) {
			throw new System.ArgumentException("can't convert extension: " + Strings.Of(e));
		}
	}
}
