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

/*
 * an object for the elements in the X.509 V3 extension block.
 */
public partial class Extension : Asn1Encodable {
	/*
	 * Subject Directory Attributes
	 */
	public static readonly DerObjectIdentifier subjectDirectoryAttributes = (new DerObjectIdentifier("2.5.29.9")).Intern();

	/*
	 * Subject Key Identifier
	 */
	public static readonly DerObjectIdentifier subjectKeyIdentifier = (new DerObjectIdentifier("2.5.29.14")).Intern();

	/*
	 * Key Usage
	 */
	public static readonly DerObjectIdentifier keyUsage = (new DerObjectIdentifier("2.5.29.15")).Intern();

	/*
	 * Private Key Usage Period
	 */
	public static readonly DerObjectIdentifier privateKeyUsagePeriod = (new DerObjectIdentifier("2.5.29.16")).Intern();

	/*
	 * Subject Alternative Name
	 */
	public static readonly DerObjectIdentifier subjectAlternativeName = (new DerObjectIdentifier("2.5.29.17")).Intern();

	/*
	 * Issuer Alternative Name
	 */
	public static readonly DerObjectIdentifier issuerAlternativeName = (new DerObjectIdentifier("2.5.29.18")).Intern();

	/*
	 * Basic Constraints
	 */
	public static readonly DerObjectIdentifier basicConstraints = (new DerObjectIdentifier("2.5.29.19")).Intern();

	/*
	 * CRL Number
	 */
	public static readonly DerObjectIdentifier cRLNumber = (new DerObjectIdentifier("2.5.29.20")).Intern();

	/*
	 * Reason code
	 */
	public static readonly DerObjectIdentifier reasonCode = (new DerObjectIdentifier("2.5.29.21")).Intern();

	/*
	 * Hold Instruction Code
	 */
	public static readonly DerObjectIdentifier instructionCode = (new DerObjectIdentifier("2.5.29.23")).Intern();

	/*
	 * Invalidity Date
	 */
	public static readonly DerObjectIdentifier invalidityDate = (new DerObjectIdentifier("2.5.29.24")).Intern();

	/*
	 * Delta CRL indicator
	 */
	public static readonly DerObjectIdentifier deltaCRLIndicator = (new DerObjectIdentifier("2.5.29.27")).Intern();

	/*
	 * Issuing Distribution Point
	 */
	public static readonly DerObjectIdentifier issuingDistributionPoint = (new DerObjectIdentifier("2.5.29.28")).Intern();

	/*
	 * Certificate Issuer
	 */
	public static readonly DerObjectIdentifier certificateIssuer = (new DerObjectIdentifier("2.5.29.29")).Intern();

	/*
	 * Name Constraints
	 */
	public static readonly DerObjectIdentifier nameConstraints = (new DerObjectIdentifier("2.5.29.30")).Intern();

	/*
	 * CRL Distribution Points
	 */
	public static readonly DerObjectIdentifier cRLDistributionPoints = (new DerObjectIdentifier("2.5.29.31")).Intern();

	/*
	 * Certificate Policies
	 */
	public static readonly DerObjectIdentifier certificatePolicies = (new DerObjectIdentifier("2.5.29.32")).Intern();

	/*
	 * Policy Mappings
	 */
	public static readonly DerObjectIdentifier policyMappings = (new DerObjectIdentifier("2.5.29.33")).Intern();

	/*
	 * Authority Key Identifier
	 */
	public static readonly DerObjectIdentifier authorityKeyIdentifier = (new DerObjectIdentifier("2.5.29.35")).Intern();

	/*
	 * Policy Constraints
	 */
	public static readonly DerObjectIdentifier policyConstraints = (new DerObjectIdentifier("2.5.29.36")).Intern();

	/*
	 * Extended Key Usage
	 */
	public static readonly DerObjectIdentifier extendedKeyUsage = (new DerObjectIdentifier("2.5.29.37")).Intern();

	/*
	 * Freshest CRL
	 */
	public static readonly DerObjectIdentifier freshestCRL = (new DerObjectIdentifier("2.5.29.46")).Intern();

	/*
	 * Inhibit Any Policy
	 */
	public static readonly DerObjectIdentifier inhibitAnyPolicy = (new DerObjectIdentifier("2.5.29.54")).Intern();

	/*
	 * Authority Info Access
	 */
	public static readonly DerObjectIdentifier authorityInfoAccess = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.1")).Intern();

	/*
	 * Subject Info Access
	 */
	public static readonly DerObjectIdentifier subjectInfoAccess = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.11")).Intern();

	/*
	 * Logo Type
	 */
	public static readonly DerObjectIdentifier logoType = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.12")).Intern();

	/*
	 * BiometricInfo
	 */
	public static readonly DerObjectIdentifier biometricInfo = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.2")).Intern();

	/*
	 * QCStatements
	 */
	public static readonly DerObjectIdentifier qCStatements = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.3")).Intern();

	/*
	 * Audit identity extension in attribute certificates.
	 */
	public static readonly DerObjectIdentifier auditIdentity = (new DerObjectIdentifier("1.3.6.1.5.5.7.1.4")).Intern();

	/*
	 * NoRevAvail extension in attribute certificates.
	 */
	public static readonly DerObjectIdentifier noRevAvail = (new DerObjectIdentifier("2.5.29.56")).Intern();

	/*
	 * RelatedCertificate extension - RFC 9763 sec. 3.
	 * <p>
	 * SHOULD NOT be marked critical. Carries a {@code RelatedCertificate}
	 * SEQUENCE binding the certificate to a separately-issued related
	 * certificate by hash; used during post-quantum migration to assert
	 * that a traditional and a post-quantum end-entity certificate belong
	 * to the same subject.
	 */
	public static readonly DerObjectIdentifier relatedCertificate = X509ObjectIdentifiers.id_pe_relatedCert;

	/*
	 * TargetInformation extension in attribute certificates.
	 */
	public static readonly DerObjectIdentifier targetInformation = (new DerObjectIdentifier("2.5.29.55")).Intern();

	/*
	 * Expired Certificates on CRL extension
	 */
	public static readonly DerObjectIdentifier expiredCertsOnCRL = (new DerObjectIdentifier("2.5.29.60")).Intern();

	/*
	 * the subject's alternative public key information
	 */
	public static readonly DerObjectIdentifier subjectAltPublicKeyInfo = (new DerObjectIdentifier("2.5.29.72")).Intern();

	/*
	 * the algorithm identifier for the alternative digital signature algorithm.
	 */
	public static readonly DerObjectIdentifier altSignatureAlgorithm = (new DerObjectIdentifier("2.5.29.73")).Intern();

	/*
	 * alternative signature shall be created by the issuer using its alternative private key.
	 */
	public static readonly DerObjectIdentifier altSignatureValue = (new DerObjectIdentifier("2.5.29.74")).Intern();

	/*
	 * Delta certificate descriptor extension of draft-bonnell-lamps-chameleon-certs. The value is the
	 * draft's prototype OID in the Entrust arc; it will change to an id-pe arc value if the extension is
	 * standardised.
	 */
	public static readonly DerObjectIdentifier deltaCertificateDescriptor = new DerObjectIdentifier("2.16.840.1.114027.80.6.1");

	private DerObjectIdentifier extnId;

	private bool critical;

	private Asn1OctetString value;

	/*
	 * Constructor using an ASN1Boolean and an OCTET STRING for the value.
	 *
	 * @param extnId the OID associated with this extension.
	 * @param critical will evaluate to true if the extension is critical, false otherwise.
	 * @param value the extension's value wrapped in an OCTET STRING.
	 */
	public Extension(DerObjectIdentifier extnId, DerBoolean critical, Asn1OctetString value) : this(extnId, critical.IsTrue, value) {
	}

	/*
	 * Constructor using a byte[] for the value.
	 *
	 * @param extnId the OID associated with this extension.
	 * @param critical true if the extension is critical, false otherwise.
	 * @param value the extension's value as a byte[] to be wrapped in an OCTET STRING.
	 */
	public Extension(DerObjectIdentifier extnId, bool critical, byte[] value) : this(extnId, critical, new DerOctetString(Arrays.Clone(value))) {
	}

	/*
	 * Constructor using an OCTET STRING for the value.
	 *
	 * @param extnId the OID associated with this extension.
	 * @param critical true if the extension is critical, false otherwise.
	 * @param value the extension's value wrapped in an OCTET STRING.
	 */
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

	/*
	 * Helper method to create an extension from any ASN.1 encodable object.
	 *
	 * @param extnId the OID associated with this extension.
	 * @param critical true if the extension is critical, false otherwise.
	 * @param value the value to be encoded into the extension's OCTET STRING.
	 * @return a new Extension with the encoding of value in the bytes of the extension's OCTET STRING.
	 * @throws IOException if the value cannot be encoded into bytes.
	 */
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

	public virtual global::Org.BouncyCastle.Asn1.Asn1Object GetParsedValue() {
		return (global::Org.BouncyCastle.Asn1.Asn1Object)(ConvertValueToObject(this));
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

	/*
	 * Convert the value of the passed in extension to an object
	 * @param ext the extension to parse
	 * @return the object the value string contains
	 * @throws IllegalArgumentException if conversion is not possible
	 */
	private static Asn1Object ConvertValueToObject(Extension ext) {
		try {
			return Asn1Object.FromByteArray(ext.ExtnValue.GetOctets());
		}
		catch (System.IO.IOException e) {
			throw new System.ArgumentException("can't convert extension: " + Strings.Of(e));
		}
	}
}
