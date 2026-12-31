namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>an object for the elements in the X.509 V3 extension block.</summary>
public partial class Extension : Asn1Encodable {
	/// <summary>Subject Directory Attributes</summary>
	public static readonly DerObjectIdentifier subjectDirectoryAttributes = (new DerObjectIdentifier("2.5.29.9")).Intern();

	/// <summary>Subject Key Identifier</summary>
	public static readonly DerObjectIdentifier subjectKeyIdentifier = (new DerObjectIdentifier("2.5.29.14")).Intern();

	/// <summary>Key Usage</summary>
	public static readonly DerObjectIdentifier keyUsage = (new DerObjectIdentifier("2.5.29.15")).Intern();

	/// <summary>Private Key Usage Period</summary>
	public static readonly DerObjectIdentifier privateKeyUsagePeriod = (new DerObjectIdentifier("2.5.29.16")).Intern();

	/// <summary>Subject Alternative Name</summary>
	public static readonly DerObjectIdentifier subjectAlternativeName = (new DerObjectIdentifier("2.5.29.17")).Intern();

	/// <summary>Issuer Alternative Name</summary>
	public static readonly DerObjectIdentifier issuerAlternativeName = (new DerObjectIdentifier("2.5.29.18")).Intern();

	/// <summary>Basic Constraints</summary>
	public static readonly DerObjectIdentifier basicConstraints = (new DerObjectIdentifier("2.5.29.19")).Intern();

	/// <summary>CRL Number</summary>
	public static readonly DerObjectIdentifier cRLNumber = (new DerObjectIdentifier("2.5.29.20")).Intern();

	/// <summary>Reason code</summary>
	public static readonly DerObjectIdentifier reasonCode = (new DerObjectIdentifier("2.5.29.21")).Intern();

	/// <summary>Hold Instruction Code</summary>
	public static readonly DerObjectIdentifier instructionCode = (new DerObjectIdentifier("2.5.29.23")).Intern();

	/// <summary>Invalidity Date</summary>
	public static readonly DerObjectIdentifier invalidityDate = (new DerObjectIdentifier("2.5.29.24")).Intern();

	/// <summary>Delta CRL indicator</summary>
	public static readonly DerObjectIdentifier deltaCRLIndicator = (new DerObjectIdentifier("2.5.29.27")).Intern();

	/// <summary>Issuing Distribution Point</summary>
	public static readonly DerObjectIdentifier issuingDistributionPoint = (new DerObjectIdentifier("2.5.29.28")).Intern();

	/// <summary>Certificate Issuer</summary>
	public static readonly DerObjectIdentifier certificateIssuer = (new DerObjectIdentifier("2.5.29.29")).Intern();

	/// <summary>Name Constraints</summary>
	public static readonly DerObjectIdentifier nameConstraints = (new DerObjectIdentifier("2.5.29.30")).Intern();

	/// <summary>CRL Distribution Points</summary>
	public static readonly DerObjectIdentifier cRLDistributionPoints = (new DerObjectIdentifier("2.5.29.31")).Intern();

	/// <summary>Certificate Policies</summary>
	public static readonly DerObjectIdentifier certificatePolicies = (new DerObjectIdentifier("2.5.29.32")).Intern();

	/// <summary>Policy Mappings</summary>
	public static readonly DerObjectIdentifier policyMappings = (new DerObjectIdentifier("2.5.29.33")).Intern();

	/// <summary>Authority Key Identifier</summary>
	public static readonly DerObjectIdentifier authorityKeyIdentifier = (new DerObjectIdentifier("2.5.29.35")).Intern();

	/// <summary>Policy Constraints</summary>
	public static readonly DerObjectIdentifier policyConstraints = (new DerObjectIdentifier("2.5.29.36")).Intern();

	/// <summary>Extended Key Usage</summary>
	public static readonly DerObjectIdentifier extendedKeyUsage = (new DerObjectIdentifier("2.5.29.37")).Intern();

	/// <summary>Freshest CRL</summary>
	public static readonly DerObjectIdentifier freshestCRL = (new DerObjectIdentifier("2.5.29.46")).Intern();

	/// <summary>Inhibit Any Policy</summary>
	public static readonly DerObjectIdentifier inhibitAnyPolicy = (new DerObjectIdentifier("2.5.29.54")).Intern();

	/// <summary>Authority Info Access</summary>
	public static readonly DerObjectIdentifier authorityInfoAccess = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.1")).Intern();

	/// <summary>Subject Info Access</summary>
	public static readonly DerObjectIdentifier subjectInfoAccess = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.11")).Intern();

	/// <summary>Logo Type</summary>
	public static readonly DerObjectIdentifier logoType = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.12")).Intern();

	/// <summary>BiometricInfo</summary>
	public static readonly DerObjectIdentifier biometricInfo = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.2")).Intern();

	/// <summary>QCStatements</summary>
	public static readonly DerObjectIdentifier qCStatements = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.3")).Intern();

	/// <summary>Audit identity extension in attribute certificates.</summary>
	public static readonly DerObjectIdentifier auditIdentity = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.4")).Intern();

	/// <summary>NoRevAvail extension in attribute certificates.</summary>
	public static readonly DerObjectIdentifier noRevAvail = (new DerObjectIdentifier("2.5.29.56")).Intern();

	/// <summary>RelatedCertificate extension - RFC 9763 sec. 3.</summary>
	/// <remarks>
	/// SHOULD NOT be marked critical. Carries a <c>RelatedCertificate</c>
	/// SEQUENCE binding the certificate to a separately-issued related
	/// certificate by hash; used during post-quantum migration to assert
	/// that a traditional and a post-quantum end-entity certificate belong
	/// to the same subject.
	/// </remarks>
	public static readonly DerObjectIdentifier relatedCertificate = IX509ObjectIdentifiers.id_pe_relatedCert;

	/// <summary>TargetInformation extension in attribute certificates.</summary>
	public static readonly DerObjectIdentifier targetInformation = (new DerObjectIdentifier("2.5.29.55")).Intern();

	/// <summary>Expired Certificates on CRL extension</summary>
	public static readonly DerObjectIdentifier expiredCertsOnCRL = (new DerObjectIdentifier("2.5.29.60")).Intern();

	/// <summary>the subject's alternative public key information</summary>
	public static readonly DerObjectIdentifier subjectAltPublicKeyInfo = (new DerObjectIdentifier("2.5.29.72")).Intern();

	/// <summary>the algorithm identifier for the alternative digital signature algorithm.</summary>
	public static readonly DerObjectIdentifier altSignatureAlgorithm = (new DerObjectIdentifier("2.5.29.73")).Intern();

	/// <summary>alternative signature shall be created by the issuer using its alternative private key.</summary>
	public static readonly DerObjectIdentifier altSignatureValue = (new DerObjectIdentifier("2.5.29.74")).Intern();

	/// <summary>
	/// Delta certificate descriptor extension of draft-bonnell-lamps-chameleon-certs. The value is the
	/// draft's prototype OID in the Entrust arc; it will change to an id-pe arc value if the extension is
	/// standardised.
	/// </summary>
	public static readonly DerObjectIdentifier deltaCertificateDescriptor = new DerObjectIdentifier("2.16.840.1.114027.80.6.1");

	private DerObjectIdentifier extnId;

	private bool critical;

	private Asn1OctetString value;

	/// <summary>Constructor using an ASN1Boolean and an OCTET STRING for the value.</summary>
	/// <param name="extnId">the OID associated with this extension.</param>
	/// <param name="critical">will evaluate to true if the extension is critical, false otherwise.</param>
	/// <param name="value">the extension's value wrapped in an OCTET STRING.</param>
	public Extension(DerObjectIdentifier extnId, DerBoolean critical, Asn1OctetString value) : this(extnId, critical.IsTrue, value) {
	}

	/// <summary>Constructor using a byte[] for the value.</summary>
	/// <param name="extnId">the OID associated with this extension.</param>
	/// <param name="critical">true if the extension is critical, false otherwise.</param>
	/// <param name="value">the extension's value as a byte[] to be wrapped in an OCTET STRING.</param>
	public Extension(DerObjectIdentifier extnId, bool critical, byte[] value) : this(extnId, critical, new DerOctetString(Arrays.Clone(value))) {
	}

	/// <summary>Constructor using an OCTET STRING for the value.</summary>
	/// <param name="extnId">the OID associated with this extension.</param>
	/// <param name="critical">true if the extension is critical, false otherwise.</param>
	/// <param name="value">the extension's value wrapped in an OCTET STRING.</param>
	public Extension(DerObjectIdentifier extnId, bool critical, Asn1OctetString value) {
		this.extnId = extnId;
		this.critical = critical;
		this.value = value;
	}

	private Extension(Asn1Sequence seq) {
		if (seq.Count == 2) {
			this.extnId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
			this.critical = false;
			this.value = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
		}
		else if (seq.Count == 3) {
			this.extnId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
			this.critical = DerBoolean.GetInstance(seq.GetObjectAt(1)).IsTrue;
			this.value = Asn1OctetString.GetInstance(seq.GetObjectAt(2));
		}
		else {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
	}

	/// <summary>Helper method to create an extension from any ASN.1 encodable object.</summary>
	/// <param name="extnId">the OID associated with this extension.</param>
	/// <param name="critical">true if the extension is critical, false otherwise.</param>
	/// <param name="value">the value to be encoded into the extension's OCTET STRING.</param>
	/// <returns>a new Extension with the encoding of value in the bytes of the extension's OCTET STRING.</returns>
	/// <remarks>Throws <c>IOException</c> if the value cannot be encoded into bytes.</remarks>
	public static Extension Create(DerObjectIdentifier extnId, bool critical, Asn1Encodable value) {
		return new Extension(extnId, critical, new DerOctetString(value.ToAsn1Object().GetEncoded()));
	}

	public static Extension GetInstance(object obj) {
		if (obj is Extension) {
			return (Extension)obj;
		}
		else if (obj != null) {
			return new Extension(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerObjectIdentifier ExtnID {
		get {
			return extnId;
		}
	}

	public virtual bool Critical {
		get {
			return critical;
		}
	}

	public virtual Asn1OctetString ExtnValue {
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
		if (this.Critical) {
			return this.ExtnValue.GetHashCode() ^ this.ExtnID.GetHashCode();
		}
		return ~(this.ExtnValue.GetHashCode() ^ this.ExtnID.GetHashCode());
	}

	public override bool Equals(object o) {
		if (!(o is Extension)) {
			return false;
		}
		Extension other = (Extension)o;
		return other.ExtnID.Equals(this.ExtnID) && other.ExtnValue.Equals(this.ExtnValue) && (other.Critical == this.Critical);
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(extnId);
		if (critical) {
			v.Add(DerBoolean.GetInstance(true));
		}
		v.Add(value);
		return new DerSequence(v);
	}

	/// <summary>Convert the value of the passed in extension to an object</summary>
	/// <param name="ext">the extension to parse</param>
	/// <returns>the object the value string contains</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if conversion is not possible</remarks>
	private static Asn1Object ConvertValueToObject(Extension ext) {
		try {
			return Asn1Object.FromByteArray(ext.ExtnValue.GetOctets());
		}
		catch (System.IO.IOException e) {
			throw new System.ArgumentException("can't convert extension: " + Strings.Of(e));
		}
	}
}
