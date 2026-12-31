namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>an object for the elements in the X.509 V3 extension block.</summary>
/// <remarks>Deprecated. use Extension</remarks>
public partial class X509Extension {
	/// <summary>Subject Directory Attributes</summary>
	public static readonly DerObjectIdentifier subjectDirectoryAttributes = new DerObjectIdentifier("2.5.29.9");

	/// <summary>Subject Key Identifier</summary>
	public static readonly DerObjectIdentifier subjectKeyIdentifier = new DerObjectIdentifier("2.5.29.14");

	/// <summary>Key Usage</summary>
	public static readonly DerObjectIdentifier keyUsage = new DerObjectIdentifier("2.5.29.15");

	/// <summary>Private Key Usage Period</summary>
	public static readonly DerObjectIdentifier privateKeyUsagePeriod = new DerObjectIdentifier("2.5.29.16");

	/// <summary>Subject Alternative Name</summary>
	public static readonly DerObjectIdentifier subjectAlternativeName = new DerObjectIdentifier("2.5.29.17");

	/// <summary>Issuer Alternative Name</summary>
	public static readonly DerObjectIdentifier issuerAlternativeName = new DerObjectIdentifier("2.5.29.18");

	/// <summary>Basic Constraints</summary>
	public static readonly DerObjectIdentifier basicConstraints = new DerObjectIdentifier("2.5.29.19");

	/// <summary>CRL Number</summary>
	public static readonly DerObjectIdentifier cRLNumber = new DerObjectIdentifier("2.5.29.20");

	/// <summary>Reason code</summary>
	public static readonly DerObjectIdentifier reasonCode = new DerObjectIdentifier("2.5.29.21");

	/// <summary>Hold Instruction Code</summary>
	public static readonly DerObjectIdentifier instructionCode = new DerObjectIdentifier("2.5.29.23");

	/// <summary>Invalidity Date</summary>
	public static readonly DerObjectIdentifier invalidityDate = new DerObjectIdentifier("2.5.29.24");

	/// <summary>Delta CRL indicator</summary>
	public static readonly DerObjectIdentifier deltaCRLIndicator = new DerObjectIdentifier("2.5.29.27");

	/// <summary>Issuing Distribution Point</summary>
	public static readonly DerObjectIdentifier issuingDistributionPoint = new DerObjectIdentifier("2.5.29.28");

	/// <summary>Certificate Issuer</summary>
	public static readonly DerObjectIdentifier certificateIssuer = new DerObjectIdentifier("2.5.29.29");

	/// <summary>Name Constraints</summary>
	public static readonly DerObjectIdentifier nameConstraints = new DerObjectIdentifier("2.5.29.30");

	/// <summary>CRL Distribution Points</summary>
	public static readonly DerObjectIdentifier cRLDistributionPoints = new DerObjectIdentifier("2.5.29.31");

	/// <summary>Certificate Policies</summary>
	public static readonly DerObjectIdentifier certificatePolicies = new DerObjectIdentifier("2.5.29.32");

	/// <summary>Policy Mappings</summary>
	public static readonly DerObjectIdentifier policyMappings = new DerObjectIdentifier("2.5.29.33");

	/// <summary>Authority Key Identifier</summary>
	public static readonly DerObjectIdentifier authorityKeyIdentifier = new DerObjectIdentifier("2.5.29.35");

	/// <summary>Policy Constraints</summary>
	public static readonly DerObjectIdentifier policyConstraints = new DerObjectIdentifier("2.5.29.36");

	/// <summary>Extended Key Usage</summary>
	public static readonly DerObjectIdentifier extendedKeyUsage = new DerObjectIdentifier("2.5.29.37");

	/// <summary>Freshest CRL</summary>
	public static readonly DerObjectIdentifier freshestCRL = new DerObjectIdentifier("2.5.29.46");

	/// <summary>Inhibit Any Policy</summary>
	public static readonly DerObjectIdentifier inhibitAnyPolicy = new DerObjectIdentifier("2.5.29.54");

	/// <summary>Authority Info Access</summary>
	public static readonly DerObjectIdentifier authorityInfoAccess = new DerObjectIdentifier("1.3.6.1.5.5.7.1.1");

	/// <summary>Subject Info Access</summary>
	public static readonly DerObjectIdentifier subjectInfoAccess = new DerObjectIdentifier("1.3.6.1.5.5.7.1.11");

	/// <summary>Logo Type</summary>
	public static readonly DerObjectIdentifier logoType = new DerObjectIdentifier("1.3.6.1.5.5.7.1.12");

	/// <summary>BiometricInfo</summary>
	public static readonly DerObjectIdentifier biometricInfo = new DerObjectIdentifier("1.3.6.1.5.5.7.1.2");

	/// <summary>QCStatements</summary>
	public static readonly DerObjectIdentifier qCStatements = new DerObjectIdentifier("1.3.6.1.5.5.7.1.3");

	/// <summary>Audit identity extension in attribute certificates.</summary>
	public static readonly DerObjectIdentifier auditIdentity = new DerObjectIdentifier("1.3.6.1.5.5.7.1.4");

	/// <summary>
	/// id-rdna-trustAnchorID, the RDN attribute carrying a trust anchor ID, defined by Section 4.1 of
	/// <see href="https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/">draft-ietf-tls-trust-anchor-ids</see> and used by
	/// <see href="https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/">Merkle Tree Certificates</see>:
	/// 1.3.6.1.5.5.7.25.3
	/// </summary>
	public static readonly DerObjectIdentifier id_rdna_trustAnchorID = new DerObjectIdentifier("1.3.6.1.5.5.7.25.3");

	/// <summary>NoRevAvail extension in attribute certificates.</summary>
	public static readonly DerObjectIdentifier noRevAvail = new DerObjectIdentifier("2.5.29.56");

	/// <summary>TargetInformation extension in attribute certificates.</summary>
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

	public virtual global::Org.BouncyCastle.Asn1.Asn1Object ParsedValue {
		get {
			return (global::Org.BouncyCastle.Asn1.Asn1Object)(ConvertValueToObject(this));
		}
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

	/// <summary>Convert the value of the passed in extension to an object</summary>
	/// <param name="ext">the extension to parse</param>
	/// <returns>the object the value string contains</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if conversion is not possible</remarks>
	public static Asn1Object ConvertValueToObject(X509Extension ext) {
		try {
			return Asn1Object.FromByteArray(ext.Value.GetOctets());
		}
		catch (System.IO.IOException e) {
			throw new System.ArgumentException("can't convert extension: " + Strings.Of(e));
		}
	}
}
