namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using BCStyle = Org.BouncyCastle.Asn1.X500.Style.BCStyle;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Longs = Org.BouncyCastle.Utilities.Longs;

/*
 * The C509 RDN Attributes Registry, Section 8.6 of draft-ietf-cose-cbor-encoded-cert-21.
 * Registered values are integers in the range 0 to 2^63 - 1.
 * <p>
 * In an int-coded RDN attribute the absolute value of the int is the registered
 * attribute value and the sign carries the DER string type: positive for utf8String,
 * negative for printableString. Attributes whose ASN.1 type is always IA5String
 * (emailAddress and domainComponent) are represented with a non-negative int
 * (Section 3.1.4).
 */
public sealed partial class C509AttributeType {
	/* Email Address (1.2.840.113549.1.9.1), always IA5String. */
	public const int EMAIL_ADDRESS = 0;

	/* Common Name (2.5.4.3). */
	public const int COMMON_NAME = 1;

	/* Surname (2.5.4.4). */
	public const int SURNAME = 2;

	/* Serial Number (2.5.4.5). */
	public const int SERIAL_NUMBER = 3;

	/* Country (2.5.4.6). */
	public const int COUNTRY = 4;

	/* Locality (2.5.4.7). */
	public const int LOCALITY = 5;

	/* State or Province (2.5.4.8). */
	public const int STATE_OR_PROVINCE = 6;

	/* Street Address (2.5.4.9). */
	public const int STREET_ADDRESS = 7;

	/* Organization (2.5.4.10). */
	public const int ORGANIZATION = 8;

	/* Organizational Unit (2.5.4.11). */
	public const int ORGANIZATIONAL_UNIT = 9;

	/* Title (2.5.4.12). */
	public const int TITLE = 10;

	/* Business Category (2.5.4.15). */
	public const int BUSINESS_CATEGORY = 11;

	/* Postal Code (2.5.4.17). */
	public const int POSTAL_CODE = 12;

	/* Given Name (2.5.4.42). */
	public const int GIVEN_NAME = 13;

	/* Initials (2.5.4.43). */
	public const int INITIALS = 14;

	/* Generation Qualifier (2.5.4.44). */
	public const int GENERATION_QUALIFIER = 15;

	/* DN Qualifier (2.5.4.46). */
	public const int DN_QUALIFIER = 16;

	/* Pseudonym (2.5.4.65). */
	public const int PSEUDONYM = 17;

	/* Organization Identifier (2.5.4.97). */
	public const int ORGANIZATION_IDENTIFIER = 18;

	/* Jurisdiction Locality Name (1.3.6.1.4.1.311.60.2.1.1). */
	public const int JURISDICTION_LOCALITY_NAME = 19;

	/* Jurisdiction State or Province (1.3.6.1.4.1.311.60.2.1.2). */
	public const int JURISDICTION_STATE_OR_PROVINCE = 20;

	/* Jurisdiction Country Name (1.3.6.1.4.1.311.60.2.1.3). */
	public const int JURISDICTION_COUNTRY_NAME = 21;

	/* Domain Component (0.9.2342.19200300.100.1.25), always IA5String. */
	public const int DOMAIN_COMPONENT = 22;

	/* Name (2.5.4.41). */
	public const int NAME = 25;

	/* Telephone Number (2.5.4.20). */
	public const int TELEPHONE_NUMBER = 26;

	/* Directory Management Domain Name (2.5.4.54). */
	public const int DMD_NAME = 27;

	/* userid (0.9.2342.19200300.100.1.1). */
	public const int UID = 28;

	/* Unstructured Name (1.2.840.113549.1.9.2). */
	public const int UNSTRUCTURED_NAME = 29;

	/* Unstructured Address (1.2.840.113549.1.9.8). */
	public const int UNSTRUCTURED_ADDRESS = 30;

	private static readonly Map<long?, DerObjectIdentifier> codeToOid;

	private static readonly Map<DerObjectIdentifier, long?> oidToCode;

	private static void Register(long code, DerObjectIdentifier oid) {
		long? boxed = Longs.ValueOf(code);
		if (codeToOid.Put(boxed, oid) != null || oidToCode.Put(oid, boxed) != null) {
			throw new System.InvalidOperationException("duplicate registry entry: " + code);
		}
	}

	/*
	 * Return the attribute type object identifier a registered value stands for, or
	 * null if the value is not registered.
	 */
	public static DerObjectIdentifier GetOID(long value) {
		return codeToOid.Get(Longs.ValueOf(value));
	}

	/*
	 * Return the registered value for an attribute type object identifier, or null if
	 * it is not registered.
	 */
	public static long? GetValue(DerObjectIdentifier oid) {
		return oidToCode.Get(oid);
	}

	/*
	 * Return true if the registered value is one whose attribute is always of type
	 * IA5String (emailAddress, domainComponent), unambiguously represented using a
	 * non-negative int per Section 3.1.4.
	 */
	public static bool IsAlwaysIA5String(long value) {
		return value == EMAIL_ADDRESS || value == DOMAIN_COMPONENT;
	}

	private C509AttributeType() {
	}

	static C509AttributeType() {
		codeToOid = new HashMap<long?, DerObjectIdentifier>();
		oidToCode = new HashMap<DerObjectIdentifier, long?>();
		{
			Register(EMAIL_ADDRESS, BCStyle.EmailAddress);
			Register(COMMON_NAME, BCStyle.CN);
			Register(SURNAME, BCStyle.SURNAME);
			Register(SERIAL_NUMBER, BCStyle.SERIALNUMBER);
			Register(COUNTRY, BCStyle.C);
			Register(LOCALITY, BCStyle.L);
			Register(STATE_OR_PROVINCE, BCStyle.ST);
			Register(STREET_ADDRESS, BCStyle.STREET);
			Register(ORGANIZATION, BCStyle.O);
			Register(ORGANIZATIONAL_UNIT, BCStyle.OU);
			Register(TITLE, BCStyle.T);
			Register(BUSINESS_CATEGORY, BCStyle.BUSINESS_CATEGORY);
			Register(POSTAL_CODE, BCStyle.POSTAL_CODE);
			Register(GIVEN_NAME, BCStyle.GIVENNAME);
			Register(INITIALS, BCStyle.INITIALS);
			Register(GENERATION_QUALIFIER, BCStyle.GENERATION);
			Register(DN_QUALIFIER, BCStyle.DN_QUALIFIER);
			Register(PSEUDONYM, BCStyle.PSEUDONYM);
			Register(ORGANIZATION_IDENTIFIER, BCStyle.ORGANIZATION_IDENTIFIER);
			Register(JURISDICTION_LOCALITY_NAME, BCStyle.JURISDICTION_L);
			Register(JURISDICTION_STATE_OR_PROVINCE, BCStyle.JURISDICTION_ST);
			Register(JURISDICTION_COUNTRY_NAME, BCStyle.JURISDICTION_C);
			Register(DOMAIN_COMPONENT, BCStyle.DC);
			Register(NAME, BCStyle.NAME);
			Register(TELEPHONE_NUMBER, BCStyle.TELEPHONE_NUMBER);
			Register(DMD_NAME, BCStyle.DMD_NAME);
			Register(UID, BCStyle.UID);
			Register(UNSTRUCTURED_NAME, BCStyle.UnstructuredName);
			Register(UNSTRUCTURED_ADDRESS, BCStyle.UnstructuredAddress);
		}
	}
}
