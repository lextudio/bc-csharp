namespace Org.BouncyCastle.Asn1.X500.Style;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using IX500NameStyle = Org.BouncyCastle.Asn1.X500.IX500NameStyle;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using Rdn = Org.BouncyCastle.Asn1.X500.Rdn;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

public partial class BCStyle : AbstractX500NameStyle {
	/// <summary>country code - StringType(SIZE(2))</summary>
	public static readonly DerObjectIdentifier C;

	/// <summary>organization - StringType(SIZE(1..64))</summary>
	public static readonly DerObjectIdentifier O;

	/// <summary>organizational unit name - StringType(SIZE(1..64))</summary>
	public static readonly DerObjectIdentifier Ou;

	/// <summary>Title</summary>
	public static readonly DerObjectIdentifier T;

	/// <summary>common name - StringType(SIZE(1..64))</summary>
	public static readonly DerObjectIdentifier Cn;

	/// <summary>device serial number name - StringType(SIZE(1..64))</summary>
	/// <remarks>Deprecated. use SERIALNUMBER or SURNAME</remarks>
	public static readonly DerObjectIdentifier Sn;

	/// <summary>street - StringType(SIZE(1..64))</summary>
	public static readonly DerObjectIdentifier Street;

	/// <summary>device serial number name - StringType(SIZE(1..64))</summary>
	public static readonly DerObjectIdentifier Serialnumber;

	/// <summary>locality name - StringType(SIZE(1..64))</summary>
	public static readonly DerObjectIdentifier L;

	/// <summary>state, or province name - StringType(SIZE(1..64))</summary>
	public static readonly DerObjectIdentifier St;

	/// <summary>Naming attributes of type X520name</summary>
	public static readonly DerObjectIdentifier Surname;

	public static readonly DerObjectIdentifier Givenname;

	public static readonly DerObjectIdentifier Initials;

	public static readonly DerObjectIdentifier Generation;

	public static readonly DerObjectIdentifier UniqueIdentifier;

	public static readonly DerObjectIdentifier Description;

	/// <summary>businessCategory - DirectoryString(SIZE(1..128)</summary>
	public static readonly DerObjectIdentifier BusinessCategory;

	/// <summary>postalCode - DirectoryString(SIZE(1..40)</summary>
	public static readonly DerObjectIdentifier PostalCode;

	/// <summary>dnQualifier - DirectoryString(SIZE(1..64)</summary>
	public static readonly DerObjectIdentifier DnQualifier;

	/// <summary>RFC 3039 Pseudonym - DirectoryString(SIZE(1..64)</summary>
	public static readonly DerObjectIdentifier Pseudonym;

	public static readonly DerObjectIdentifier Role;

	/// <summary>RFC 3039 DateOfBirth - GeneralizedTime - YYYYMMDD000000Z</summary>
	public static readonly DerObjectIdentifier DateOfBirth;

	/// <summary>RFC 3039 PlaceOfBirth - DirectoryString(SIZE(1..128)</summary>
	public static readonly DerObjectIdentifier PlaceOfBirth;

	/// <summary>RFC 3039 Gender - PrintableString (SIZE(1)) -- "M", "F", "m" or "f"</summary>
	public static readonly DerObjectIdentifier Gender;

	/// <summary>
	/// RFC 3039 CountryOfCitizenship - PrintableString (SIZE (2)) -- ISO 3166
	/// codes only
	/// </summary>
	public static readonly DerObjectIdentifier CountryOfCitizenship;

	/// <summary>
	/// RFC 3039 CountryOfResidence - PrintableString (SIZE (2)) -- ISO 3166
	/// codes only
	/// </summary>
	public static readonly DerObjectIdentifier CountryOfResidence;

	/// <summary>ISIS-MTT NameAtBirth - DirectoryString(SIZE(1..64)</summary>
	public static readonly DerObjectIdentifier NameAtBirth;

	/// <summary>
	/// RFC 3039 PostalAddress - SEQUENCE SIZE (1..6) OF
	/// DirectoryString(SIZE(1..30))
	/// </summary>
	public static readonly DerObjectIdentifier PostalAddress;

	/// <summary>RFC 2256 dmdName</summary>
	public static readonly DerObjectIdentifier DmdName;

	/// <summary>id-at-telephoneNumber</summary>
	public static readonly DerObjectIdentifier TelephoneNumber;

	/// <summary>id-at-name</summary>
	public static readonly DerObjectIdentifier Name;

	/// <summary>id-at-organizationIdentifier</summary>
	public static readonly DerObjectIdentifier OrganizationIdentifier;

	/// <summary>Email address (RSA PKCS#9 extension) - IA5String.</summary>
	/// <remarks>Note: if you're trying to be ultra orthodox, don't use this! It shouldn't be in here.</remarks>
	public static readonly DerObjectIdentifier EmailAddress;

	/// <summary>more from PKCS#9</summary>
	public static readonly DerObjectIdentifier UnstructuredName;

	public static readonly DerObjectIdentifier UnstructuredAddress;

	/// <summary>email address in Verisign certificates</summary>
	public static readonly DerObjectIdentifier E;

	/*
	 * others...
	 */
	public static readonly DerObjectIdentifier Dc;

	/// <summary>LDAP User id.</summary>
	public static readonly DerObjectIdentifier Uid;

	/// <summary>CA/Browser Forum https://cabforum.org/uploads/CA-Browser-Forum-BR-v2.0.0.pdf, Table 78</summary>
	public static readonly DerObjectIdentifier JurisdictionC;

	/// <summary>CA/Browser Forum https://cabforum.org/uploads/CA-Browser-Forum-BR-v2.0.0.pdf, Table 78</summary>
	public static readonly DerObjectIdentifier JurisdictionSt;

	/// <summary>CA/Browser Forum https://cabforum.org/uploads/CA-Browser-Forum-BR-v2.0.0.pdf, Table 78</summary>
	public static readonly DerObjectIdentifier JurisdictionL;

	/// <summary>
	/// default look up table translating OID values into their common symbols following
	/// the convention in RFC 2253 with a few extras
	/// </summary>
	private static readonly Hashtable<object, object> DefaultSymbols;

	/// <summary>look up table translating common symbols into their OIDS.</summary>
	private static readonly Hashtable<object, object> DefaultLookUp;

	/// <summary>Singleton instance.</summary>
	public static readonly IX500NameStyle INSTANCE;

	protected readonly Hashtable<object, object> defaultLookUp;

	protected readonly Hashtable<object, object> defaultSymbols;

	protected BCStyle() {
		defaultSymbols = AbstractX500NameStyle.CopyHashTable(DefaultSymbols);
		defaultLookUp = AbstractX500NameStyle.CopyHashTable(DefaultLookUp);
	}

	protected override Asn1Encodable EncodeStringValue(DerObjectIdentifier oid, string value) {
		if (oid.Equals(EmailAddress) || oid.Equals(Dc)) {
			return new DerIA5String(value);
		}
		else if (oid.Equals(DateOfBirth)) {
			return new Asn1GeneralizedTime(value);
		}
		else if (oid.Equals(C) || oid.Equals(Serialnumber) || oid.Equals(DnQualifier) || oid.Equals(TelephoneNumber) || oid.Equals(JurisdictionC)) {
			if ((oid.Equals(C) || oid.Equals(JurisdictionC)) && value.Length != 2) {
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
		else if (oid.Equals(Cn) && value.Length > 64) {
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
		Rdn[] rdns = name.RDNs;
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
		Ou = (new DerObjectIdentifier("2.5.4.11")).Intern();
		T = (new DerObjectIdentifier("2.5.4.12")).Intern();
		Cn = (new DerObjectIdentifier("2.5.4.3")).Intern();
		Sn = (new DerObjectIdentifier("2.5.4.5")).Intern();
		Street = (new DerObjectIdentifier("2.5.4.9")).Intern();
		Serialnumber = (new DerObjectIdentifier("2.5.4.5")).Intern();
		L = (new DerObjectIdentifier("2.5.4.7")).Intern();
		St = (new DerObjectIdentifier("2.5.4.8")).Intern();
		Surname = (new DerObjectIdentifier("2.5.4.4")).Intern();
		Givenname = (new DerObjectIdentifier("2.5.4.42")).Intern();
		Initials = (new DerObjectIdentifier("2.5.4.43")).Intern();
		Generation = (new DerObjectIdentifier("2.5.4.44")).Intern();
		UniqueIdentifier = (new DerObjectIdentifier("2.5.4.45")).Intern();
		Description = (new DerObjectIdentifier("2.5.4.13")).Intern();
		BusinessCategory = (new DerObjectIdentifier("2.5.4.15")).Intern();
		PostalCode = (new DerObjectIdentifier("2.5.4.17")).Intern();
		DnQualifier = (new DerObjectIdentifier("2.5.4.46")).Intern();
		Pseudonym = (new DerObjectIdentifier("2.5.4.65")).Intern();
		Role = (new DerObjectIdentifier("2.5.4.72")).Intern();
		DateOfBirth = IX509ObjectIdentifiers.id_pda.Branch("1").Intern();
		PlaceOfBirth = IX509ObjectIdentifiers.id_pda.Branch("2").Intern();
		Gender = IX509ObjectIdentifiers.id_pda.Branch("3").Intern();
		CountryOfCitizenship = IX509ObjectIdentifiers.id_pda.Branch("4").Intern();
		CountryOfResidence = IX509ObjectIdentifiers.id_pda.Branch("5").Intern();
		NameAtBirth = (new DerObjectIdentifier("1.3.36.8.3.14")).Intern();
		PostalAddress = (new DerObjectIdentifier("2.5.4.16")).Intern();
		DmdName = (new DerObjectIdentifier("2.5.4.54")).Intern();
		TelephoneNumber = IX509ObjectIdentifiers.id_at_telephoneNumber;
		Name = IX509ObjectIdentifiers.id_at_name;
		OrganizationIdentifier = IX509ObjectIdentifiers.id_at_organizationIdentifier;
		EmailAddress = IPkcsObjectIdentifiers.Pkcs9AtEmailAddress;
		UnstructuredName = IPkcsObjectIdentifiers.Pkcs9AtUnstructuredName;
		UnstructuredAddress = IPkcsObjectIdentifiers.Pkcs9AtUnstructuredAddress;
		E = EmailAddress;
		Dc = new DerObjectIdentifier("0.9.2342.19200300.100.1.25");
		Uid = new DerObjectIdentifier("0.9.2342.19200300.100.1.1");
		JurisdictionC = new DerObjectIdentifier("1.3.6.1.4.1.311.60.2.1.3");
		JurisdictionSt = new DerObjectIdentifier("1.3.6.1.4.1.311.60.2.1.2");
		JurisdictionL = new DerObjectIdentifier("1.3.6.1.4.1.311.60.2.1.1");
		DefaultSymbols = new Hashtable<object, object>();
		DefaultLookUp = new Hashtable<object, object>();
		{
			DefaultSymbols.Put(C, "C");
			DefaultSymbols.Put(O, "O");
			DefaultSymbols.Put(T, "T");
			DefaultSymbols.Put(Ou, "OU");
			DefaultSymbols.Put(Cn, "CN");
			DefaultSymbols.Put(L, "L");
			DefaultSymbols.Put(St, "ST");
			DefaultSymbols.Put(Serialnumber, "SERIALNUMBER");
			DefaultSymbols.Put(EmailAddress, "E");
			DefaultSymbols.Put(Dc, "DC");
			DefaultSymbols.Put(Uid, "UID");
			DefaultSymbols.Put(Street, "STREET");
			DefaultSymbols.Put(Surname, "SURNAME");
			DefaultSymbols.Put(Givenname, "GIVENNAME");
			DefaultSymbols.Put(Initials, "INITIALS");
			DefaultSymbols.Put(Generation, "GENERATION");
			DefaultSymbols.Put(Description, "DESCRIPTION");
			DefaultSymbols.Put(Role, "ROLE");
			DefaultSymbols.Put(UnstructuredAddress, "unstructuredAddress");
			DefaultSymbols.Put(UnstructuredName, "unstructuredName");
			DefaultSymbols.Put(UniqueIdentifier, "UniqueIdentifier");
			DefaultSymbols.Put(DnQualifier, "DN");
			DefaultSymbols.Put(Pseudonym, "Pseudonym");
			DefaultSymbols.Put(PostalAddress, "PostalAddress");
			DefaultSymbols.Put(NameAtBirth, "NameAtBirth");
			DefaultSymbols.Put(CountryOfCitizenship, "CountryOfCitizenship");
			DefaultSymbols.Put(CountryOfResidence, "CountryOfResidence");
			DefaultSymbols.Put(Gender, "Gender");
			DefaultSymbols.Put(PlaceOfBirth, "PlaceOfBirth");
			DefaultSymbols.Put(DateOfBirth, "DateOfBirth");
			DefaultSymbols.Put(PostalCode, "PostalCode");
			DefaultSymbols.Put(BusinessCategory, "BusinessCategory");
			DefaultSymbols.Put(TelephoneNumber, "TelephoneNumber");
			DefaultSymbols.Put(Name, "Name");
			DefaultSymbols.Put(OrganizationIdentifier, "organizationIdentifier");
			DefaultSymbols.Put(JurisdictionC, "jurisdictionCountry");
			DefaultSymbols.Put(JurisdictionSt, "jurisdictionState");
			DefaultSymbols.Put(JurisdictionL, "jurisdictionLocality");
			DefaultLookUp.Put("c", C);
			DefaultLookUp.Put("o", O);
			DefaultLookUp.Put("t", T);
			DefaultLookUp.Put("ou", Ou);
			DefaultLookUp.Put("cn", Cn);
			DefaultLookUp.Put("l", L);
			DefaultLookUp.Put("st", St);
			// Microsoft CertNameToStr emits "S" for stateOrProvinceName (2.5.4.8),
			// differing from the RFC 2253/4514 short form "ST"; accept it on parse.
			DefaultLookUp.Put("s", St);
			DefaultLookUp.Put("sn", Surname);
			DefaultLookUp.Put("serialnumber", Serialnumber);
			DefaultLookUp.Put("street", Street);
			DefaultLookUp.Put("emailaddress", E);
			DefaultLookUp.Put("dc", Dc);
			DefaultLookUp.Put("e", E);
			DefaultLookUp.Put("uid", Uid);
			DefaultLookUp.Put("surname", Surname);
			DefaultLookUp.Put("givenname", Givenname);
			DefaultLookUp.Put("initials", Initials);
			DefaultLookUp.Put("generation", Generation);
			DefaultLookUp.Put("description", Description);
			DefaultLookUp.Put("role", Role);
			DefaultLookUp.Put("unstructuredaddress", UnstructuredAddress);
			DefaultLookUp.Put("unstructuredname", UnstructuredName);
			DefaultLookUp.Put("uniqueidentifier", UniqueIdentifier);
			DefaultLookUp.Put("dn", DnQualifier);
			DefaultLookUp.Put("dnq", DnQualifier);
			DefaultLookUp.Put("dnqualifier", DnQualifier);
			DefaultLookUp.Put("pseudonym", Pseudonym);
			DefaultLookUp.Put("postaladdress", PostalAddress);
			DefaultLookUp.Put("nameatbirth", NameAtBirth);
			DefaultLookUp.Put("countryofcitizenship", CountryOfCitizenship);
			DefaultLookUp.Put("countryofresidence", CountryOfResidence);
			DefaultLookUp.Put("gender", Gender);
			DefaultLookUp.Put("placeofbirth", PlaceOfBirth);
			DefaultLookUp.Put("dateofbirth", DateOfBirth);
			DefaultLookUp.Put("postalcode", PostalCode);
			DefaultLookUp.Put("businesscategory", BusinessCategory);
			DefaultLookUp.Put("telephonenumber", TelephoneNumber);
			DefaultLookUp.Put("name", Name);
			DefaultLookUp.Put("organizationidentifier", OrganizationIdentifier);
			DefaultLookUp.Put("jurisdictioncountry", JurisdictionC);
			DefaultLookUp.Put("jurisdictionstate", JurisdictionSt);
			DefaultLookUp.Put("jurisdictionlocality", JurisdictionL);
		}
		INSTANCE = new BCStyle();
	}
}
