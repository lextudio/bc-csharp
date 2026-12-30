namespace Org.BouncyCastle.Asn1.X500.Style;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using IX500NameStyle = Org.BouncyCastle.Asn1.X500.IX500NameStyle;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
using Rdn = Org.BouncyCastle.Asn1.X500.Rdn;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;

public partial class BCStyle : AbstractX500NameStyle {
	/*
	 * country code - StringType(SIZE(2))
	 */
	public static readonly DerObjectIdentifier C;

	/*
	 * organization - StringType(SIZE(1..64))
	 */
	public static readonly DerObjectIdentifier O;

	/*
	 * organizational unit name - StringType(SIZE(1..64))
	 */
	public static readonly DerObjectIdentifier OU;

	/*
	 * Title
	 */
	public static readonly DerObjectIdentifier T;

	/*
	 * common name - StringType(SIZE(1..64))
	 */
	public static readonly DerObjectIdentifier CN;

	/*
	 * device serial number name - StringType(SIZE(1..64))
	 * @deprecated use SERIALNUMBER or SURNAME
	 */
	public static readonly DerObjectIdentifier SN;

	/*
	 * street - StringType(SIZE(1..64))
	 */
	public static readonly DerObjectIdentifier STREET;

	/*
	 * device serial number name - StringType(SIZE(1..64))
	 */
	public static readonly DerObjectIdentifier SERIALNUMBER;

	/*
	 * locality name - StringType(SIZE(1..64))
	 */
	public static readonly DerObjectIdentifier L;

	/*
	 * state, or province name - StringType(SIZE(1..64))
	 */
	public static readonly DerObjectIdentifier ST;

	/*
	 * Naming attributes of type X520name
	 */
	public static readonly DerObjectIdentifier SURNAME;

	public static readonly DerObjectIdentifier GIVENNAME;

	public static readonly DerObjectIdentifier INITIALS;

	public static readonly DerObjectIdentifier GENERATION;

	public static readonly DerObjectIdentifier UNIQUE_IDENTIFIER;

	public static readonly DerObjectIdentifier DESCRIPTION;

	/*
	 * businessCategory - DirectoryString(SIZE(1..128)
	 */
	public static readonly DerObjectIdentifier BUSINESS_CATEGORY;

	/*
	 * postalCode - DirectoryString(SIZE(1..40)
	 */
	public static readonly DerObjectIdentifier POSTAL_CODE;

	/*
	 * dnQualifier - DirectoryString(SIZE(1..64)
	 */
	public static readonly DerObjectIdentifier DN_QUALIFIER;

	/*
	 * RFC 3039 Pseudonym - DirectoryString(SIZE(1..64)
	 */
	public static readonly DerObjectIdentifier PSEUDONYM;

	public static readonly DerObjectIdentifier ROLE;

	/*
	 * RFC 3039 DateOfBirth - GeneralizedTime - YYYYMMDD000000Z
	 */
	public static readonly DerObjectIdentifier DATE_OF_BIRTH;

	/*
	 * RFC 3039 PlaceOfBirth - DirectoryString(SIZE(1..128)
	 */
	public static readonly DerObjectIdentifier PLACE_OF_BIRTH;

	/*
	 * RFC 3039 Gender - PrintableString (SIZE(1)) -- "M", "F", "m" or "f"
	 */
	public static readonly DerObjectIdentifier GENDER;

	/*
	 * RFC 3039 CountryOfCitizenship - PrintableString (SIZE (2)) -- ISO 3166
	 * codes only
	 */
	public static readonly DerObjectIdentifier COUNTRY_OF_CITIZENSHIP;

	/*
	 * RFC 3039 CountryOfResidence - PrintableString (SIZE (2)) -- ISO 3166
	 * codes only
	 */
	public static readonly DerObjectIdentifier COUNTRY_OF_RESIDENCE;

	/*
	 * ISIS-MTT NameAtBirth - DirectoryString(SIZE(1..64)
	 */
	public static readonly DerObjectIdentifier NAME_AT_BIRTH;

	/*
	 * RFC 3039 PostalAddress - SEQUENCE SIZE (1..6) OF
	 * DirectoryString(SIZE(1..30))
	 */
	public static readonly DerObjectIdentifier POSTAL_ADDRESS;

	/*
	 * RFC 2256 dmdName
	 */
	public static readonly DerObjectIdentifier DMD_NAME;

	/*
	 * id-at-telephoneNumber
	 */
	public static readonly DerObjectIdentifier TELEPHONE_NUMBER;

	/*
	 * id-at-name
	 */
	public static readonly DerObjectIdentifier NAME;

	/*
	 * id-at-organizationIdentifier
	 */
	public static readonly DerObjectIdentifier ORGANIZATION_IDENTIFIER;

	/*
	 * Email address (RSA PKCS#9 extension) - IA5String.
	 * <p>Note: if you're trying to be ultra orthodox, don't use this! It shouldn't be in here.
	 */
	public static readonly DerObjectIdentifier EmailAddress;

	/*
	 * more from PKCS#9
	 */
	public static readonly DerObjectIdentifier UnstructuredName;

	public static readonly DerObjectIdentifier UnstructuredAddress;

	/*
	 * email address in Verisign certificates
	 */
	public static readonly DerObjectIdentifier E;

	/*
	 * others...
	 */
	public static readonly DerObjectIdentifier DC;

	/*
	 * LDAP User id.
	 */
	public static readonly DerObjectIdentifier UID;

	/*
	 * CA/Browser Forum https://cabforum.org/uploads/CA-Browser-Forum-BR-v2.0.0.pdf, Table 78
	 */
	public static readonly DerObjectIdentifier JURISDICTION_C;

	/*
	 * CA/Browser Forum https://cabforum.org/uploads/CA-Browser-Forum-BR-v2.0.0.pdf, Table 78
	 */
	public static readonly DerObjectIdentifier JURISDICTION_ST;

	/*
	 * CA/Browser Forum https://cabforum.org/uploads/CA-Browser-Forum-BR-v2.0.0.pdf, Table 78
	 */
	public static readonly DerObjectIdentifier JURISDICTION_L;

	/*
	 * default look up table translating OID values into their common symbols following
	 * the convention in RFC 2253 with a few extras
	 */
	private static readonly Hashtable<object, object> DefaultSymbols;

	/*
	 * look up table translating common symbols into their OIDS.
	 */
	private static readonly Hashtable<object, object> DefaultLookUp;

	/*
	 * Singleton instance.
	 */
	public static readonly IX500NameStyle INSTANCE;

	protected readonly Hashtable<object, object> defaultLookUp;

	protected readonly Hashtable<object, object> defaultSymbols;

	protected BCStyle() {
		defaultSymbols = AbstractX500NameStyle.CopyHashTable(DefaultSymbols);
		defaultLookUp = AbstractX500NameStyle.CopyHashTable(DefaultLookUp);
	}

	protected override Asn1Encodable EncodeStringValue(DerObjectIdentifier oid, string value) {
		if (oid.Equals(EmailAddress) || oid.Equals(DC)) {
			return new DerIA5String(value);
		}
		else if (oid.Equals(DATE_OF_BIRTH)) {
			return new Asn1GeneralizedTime(value);
		}
		else if (oid.Equals(C) || oid.Equals(SERIALNUMBER) || oid.Equals(DN_QUALIFIER) || oid.Equals(TELEPHONE_NUMBER) || oid.Equals(JURISDICTION_C)) {
			if ((oid.Equals(C) || oid.Equals(JURISDICTION_C)) && value.Length != 2) {
				// RFC 5280 sec. 4.1.2.4 / X.520: countryName is
				// PrintableString (SIZE (2)). CAB Forum Baseline
				// Requirements 7.1.4.2.1 narrows this to a valid ISO 3166-1
				// alpha-2 code. Reject obvious-wrong-length input at
				// build time rather than encode a non-spec value that
				// will be rejected downstream (github #2011).
				throw new System.ArgumentException("country code attribute " + oid.Id + " must be exactly 2 characters per ISO 3166-1 / X.520, got " + value.Length + ": '" + value + "'");
			}
			return new DerPrintableString(value);
		}
		else if (oid.Equals(CN) && value.Length > 64) {
			// RFC 5280 sec. A.1 / X.520: commonName is DirectoryString
			// { ub-common-name } with ub-common-name = 64. OpenSSL and most
			// validators reject longer values, so reject at build time
			// rather than emit a cert that won't verify downstream.
			// Existing DER-encoded names with longer CNs still parse
			// because the parse path does not route through this method
			// (github #750).
			throw new System.ArgumentException("commonName length " + value.Length + " exceeds RFC 5280 ub-common-name (64): '" + value + "'");
		}
		return base.EncodeStringValue(oid, value);
	}

	public override string OidToDisplayName(DerObjectIdentifier oid) {
		return (string)defaultSymbols.Get(oid);
	}

	public override string[] OidToAttrNames(DerObjectIdentifier oid) {
		return IetfUtilities.FindAttrNamesForOID(oid, defaultLookUp);
	}

	public override DerObjectIdentifier AttrNameToOID(string attrName) {
		return IetfUtilities.DecodeAttrName(attrName, defaultLookUp);
	}

	public override Rdn[] FromString(string dirName) {
		return IetfUtilities.RDNsFromString(dirName, this);
	}

	public override string ToString(X500Name name) {
		StringBuilder buf = new StringBuilder();
		bool first = true;
		Rdn[] rdns = name.GetRDNs();
		for (int i = 0; i < rdns.Length; i++) {
			if (first) {
				first = false;
			}
			else {
				buf.Append(',');
			}
			IetfUtilities.AppendRDN(buf, rdns[i], defaultSymbols);
		}
		return buf.ToString();
	}

	static BCStyle() {
		C = (new DerObjectIdentifier("2.5.4.6")).Intern();
		O = (new DerObjectIdentifier("2.5.4.10")).Intern();
		OU = (new DerObjectIdentifier("2.5.4.11")).Intern();
		T = (new DerObjectIdentifier("2.5.4.12")).Intern();
		CN = (new DerObjectIdentifier("2.5.4.3")).Intern();
		SN = (new DerObjectIdentifier("2.5.4.5")).Intern();
		STREET = (new DerObjectIdentifier("2.5.4.9")).Intern();
		SERIALNUMBER = (new DerObjectIdentifier("2.5.4.5")).Intern();
		L = (new DerObjectIdentifier("2.5.4.7")).Intern();
		ST = (new DerObjectIdentifier("2.5.4.8")).Intern();
		SURNAME = (new DerObjectIdentifier("2.5.4.4")).Intern();
		GIVENNAME = (new DerObjectIdentifier("2.5.4.42")).Intern();
		INITIALS = (new DerObjectIdentifier("2.5.4.43")).Intern();
		GENERATION = (new DerObjectIdentifier("2.5.4.44")).Intern();
		UNIQUE_IDENTIFIER = (new DerObjectIdentifier("2.5.4.45")).Intern();
		DESCRIPTION = (new DerObjectIdentifier("2.5.4.13")).Intern();
		BUSINESS_CATEGORY = (new DerObjectIdentifier("2.5.4.15")).Intern();
		POSTAL_CODE = (new DerObjectIdentifier("2.5.4.17")).Intern();
		DN_QUALIFIER = (new DerObjectIdentifier("2.5.4.46")).Intern();
		PSEUDONYM = (new DerObjectIdentifier("2.5.4.65")).Intern();
		ROLE = (new DerObjectIdentifier("2.5.4.72")).Intern();
		DATE_OF_BIRTH = X509ObjectIdentifiers.id_pda.Branch("1").Intern();
		PLACE_OF_BIRTH = X509ObjectIdentifiers.id_pda.Branch("2").Intern();
		GENDER = X509ObjectIdentifiers.id_pda.Branch("3").Intern();
		COUNTRY_OF_CITIZENSHIP = X509ObjectIdentifiers.id_pda.Branch("4").Intern();
		COUNTRY_OF_RESIDENCE = X509ObjectIdentifiers.id_pda.Branch("5").Intern();
		NAME_AT_BIRTH = (new DerObjectIdentifier("1.3.36.8.3.14")).Intern();
		POSTAL_ADDRESS = (new DerObjectIdentifier("2.5.4.16")).Intern();
		DMD_NAME = (new DerObjectIdentifier("2.5.4.54")).Intern();
		TELEPHONE_NUMBER = X509ObjectIdentifiers.id_at_telephoneNumber;
		NAME = X509ObjectIdentifiers.id_at_name;
		ORGANIZATION_IDENTIFIER = X509ObjectIdentifiers.id_at_organizationIdentifier;
		EmailAddress = PkcsObjectIdentifiers.Pkcs9AtEmailAddress;
		UnstructuredName = PkcsObjectIdentifiers.Pkcs9AtUnstructuredName;
		UnstructuredAddress = PkcsObjectIdentifiers.Pkcs9AtUnstructuredAddress;
		E = EmailAddress;
		DC = new DerObjectIdentifier("0.9.2342.19200300.100.1.25");
		UID = new DerObjectIdentifier("0.9.2342.19200300.100.1.1");
		JURISDICTION_C = new DerObjectIdentifier("1.3.6.1.4.1.311.60.2.1.3");
		JURISDICTION_ST = new DerObjectIdentifier("1.3.6.1.4.1.311.60.2.1.2");
		JURISDICTION_L = new DerObjectIdentifier("1.3.6.1.4.1.311.60.2.1.1");
		DefaultSymbols = new Hashtable<object, object>();
		DefaultLookUp = new Hashtable<object, object>();
		{
			DefaultSymbols.Put(C, "C");
			DefaultSymbols.Put(O, "O");
			DefaultSymbols.Put(T, "T");
			DefaultSymbols.Put(OU, "OU");
			DefaultSymbols.Put(CN, "CN");
			DefaultSymbols.Put(L, "L");
			DefaultSymbols.Put(ST, "ST");
			DefaultSymbols.Put(SERIALNUMBER, "SERIALNUMBER");
			DefaultSymbols.Put(EmailAddress, "E");
			DefaultSymbols.Put(DC, "DC");
			DefaultSymbols.Put(UID, "UID");
			DefaultSymbols.Put(STREET, "STREET");
			DefaultSymbols.Put(SURNAME, "SURNAME");
			DefaultSymbols.Put(GIVENNAME, "GIVENNAME");
			DefaultSymbols.Put(INITIALS, "INITIALS");
			DefaultSymbols.Put(GENERATION, "GENERATION");
			DefaultSymbols.Put(DESCRIPTION, "DESCRIPTION");
			DefaultSymbols.Put(ROLE, "ROLE");
			DefaultSymbols.Put(UnstructuredAddress, "unstructuredAddress");
			DefaultSymbols.Put(UnstructuredName, "unstructuredName");
			DefaultSymbols.Put(UNIQUE_IDENTIFIER, "UniqueIdentifier");
			DefaultSymbols.Put(DN_QUALIFIER, "DN");
			DefaultSymbols.Put(PSEUDONYM, "Pseudonym");
			DefaultSymbols.Put(POSTAL_ADDRESS, "PostalAddress");
			DefaultSymbols.Put(NAME_AT_BIRTH, "NameAtBirth");
			DefaultSymbols.Put(COUNTRY_OF_CITIZENSHIP, "CountryOfCitizenship");
			DefaultSymbols.Put(COUNTRY_OF_RESIDENCE, "CountryOfResidence");
			DefaultSymbols.Put(GENDER, "Gender");
			DefaultSymbols.Put(PLACE_OF_BIRTH, "PlaceOfBirth");
			DefaultSymbols.Put(DATE_OF_BIRTH, "DateOfBirth");
			DefaultSymbols.Put(POSTAL_CODE, "PostalCode");
			DefaultSymbols.Put(BUSINESS_CATEGORY, "BusinessCategory");
			DefaultSymbols.Put(TELEPHONE_NUMBER, "TelephoneNumber");
			DefaultSymbols.Put(NAME, "Name");
			DefaultSymbols.Put(ORGANIZATION_IDENTIFIER, "organizationIdentifier");
			DefaultSymbols.Put(JURISDICTION_C, "jurisdictionCountry");
			DefaultSymbols.Put(JURISDICTION_ST, "jurisdictionState");
			DefaultSymbols.Put(JURISDICTION_L, "jurisdictionLocality");
			DefaultLookUp.Put("c", C);
			DefaultLookUp.Put("o", O);
			DefaultLookUp.Put("t", T);
			DefaultLookUp.Put("ou", OU);
			DefaultLookUp.Put("cn", CN);
			DefaultLookUp.Put("l", L);
			DefaultLookUp.Put("st", ST);
			// Microsoft CertNameToStr emits "S" for stateOrProvinceName (2.5.4.8),
			// differing from the RFC 2253/4514 short form "ST"; accept it on parse.
			DefaultLookUp.Put("s", ST);
			DefaultLookUp.Put("sn", SURNAME);
			DefaultLookUp.Put("serialnumber", SERIALNUMBER);
			DefaultLookUp.Put("street", STREET);
			DefaultLookUp.Put("emailaddress", E);
			DefaultLookUp.Put("dc", DC);
			DefaultLookUp.Put("e", E);
			DefaultLookUp.Put("uid", UID);
			DefaultLookUp.Put("surname", SURNAME);
			DefaultLookUp.Put("givenname", GIVENNAME);
			DefaultLookUp.Put("initials", INITIALS);
			DefaultLookUp.Put("generation", GENERATION);
			DefaultLookUp.Put("description", DESCRIPTION);
			DefaultLookUp.Put("role", ROLE);
			DefaultLookUp.Put("unstructuredaddress", UnstructuredAddress);
			DefaultLookUp.Put("unstructuredname", UnstructuredName);
			DefaultLookUp.Put("uniqueidentifier", UNIQUE_IDENTIFIER);
			DefaultLookUp.Put("dn", DN_QUALIFIER);
			DefaultLookUp.Put("dnq", DN_QUALIFIER);
			DefaultLookUp.Put("dnqualifier", DN_QUALIFIER);
			DefaultLookUp.Put("pseudonym", PSEUDONYM);
			DefaultLookUp.Put("postaladdress", POSTAL_ADDRESS);
			DefaultLookUp.Put("nameatbirth", NAME_AT_BIRTH);
			DefaultLookUp.Put("countryofcitizenship", COUNTRY_OF_CITIZENSHIP);
			DefaultLookUp.Put("countryofresidence", COUNTRY_OF_RESIDENCE);
			DefaultLookUp.Put("gender", GENDER);
			DefaultLookUp.Put("placeofbirth", PLACE_OF_BIRTH);
			DefaultLookUp.Put("dateofbirth", DATE_OF_BIRTH);
			DefaultLookUp.Put("postalcode", POSTAL_CODE);
			DefaultLookUp.Put("businesscategory", BUSINESS_CATEGORY);
			DefaultLookUp.Put("telephonenumber", TELEPHONE_NUMBER);
			DefaultLookUp.Put("name", NAME);
			DefaultLookUp.Put("organizationidentifier", ORGANIZATION_IDENTIFIER);
			DefaultLookUp.Put("jurisdictioncountry", JURISDICTION_C);
			DefaultLookUp.Put("jurisdictionstate", JURISDICTION_ST);
			DefaultLookUp.Put("jurisdictionlocality", JURISDICTION_L);
		}
		INSTANCE = new BCStyle();
	}
}
