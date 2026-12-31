namespace Org.BouncyCastle.Asn1.X500.Style;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using IX500NameStyle = Org.BouncyCastle.Asn1.X500.IX500NameStyle;
using Rdn = Org.BouncyCastle.Asn1.X500.Rdn;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

public partial class Rfc4519Style : AbstractX500NameStyle {
	public static readonly DerObjectIdentifier businessCategory;

	public static readonly DerObjectIdentifier c;

	public static readonly DerObjectIdentifier cn;

	public static readonly DerObjectIdentifier dc;

	public static readonly DerObjectIdentifier description;

	public static readonly DerObjectIdentifier destinationIndicator;

	public static readonly DerObjectIdentifier distinguishedName;

	public static readonly DerObjectIdentifier dnQualifier;

	public static readonly DerObjectIdentifier enhancedSearchGuide;

	public static readonly DerObjectIdentifier facsimileTelephoneNumber;

	public static readonly DerObjectIdentifier generationQualifier;

	public static readonly DerObjectIdentifier givenName;

	public static readonly DerObjectIdentifier houseIdentifier;

	public static readonly DerObjectIdentifier initials;

	public static readonly DerObjectIdentifier internationalISDNNumber;

	public static readonly DerObjectIdentifier l;

	public static readonly DerObjectIdentifier member;

	public static readonly DerObjectIdentifier name;

	public static readonly DerObjectIdentifier o;

	public static readonly DerObjectIdentifier ou;

	public static readonly DerObjectIdentifier owner;

	public static readonly DerObjectIdentifier physicalDeliveryOfficeName;

	public static readonly DerObjectIdentifier postalAddress;

	public static readonly DerObjectIdentifier postalCode;

	public static readonly DerObjectIdentifier postOfficeBox;

	public static readonly DerObjectIdentifier preferredDeliveryMethod;

	public static readonly DerObjectIdentifier registeredAddress;

	public static readonly DerObjectIdentifier roleOccupant;

	public static readonly DerObjectIdentifier searchGuide;

	public static readonly DerObjectIdentifier seeAlso;

	public static readonly DerObjectIdentifier serialNumber;

	public static readonly DerObjectIdentifier sn;

	public static readonly DerObjectIdentifier st;

	public static readonly DerObjectIdentifier street;

	public static readonly DerObjectIdentifier telephoneNumber;

	public static readonly DerObjectIdentifier teletexTerminalIdentifier;

	public static readonly DerObjectIdentifier telexNumber;

	public static readonly DerObjectIdentifier title;

	public static readonly DerObjectIdentifier uid;

	public static readonly DerObjectIdentifier uniqueMember;

	public static readonly DerObjectIdentifier userPassword;

	public static readonly DerObjectIdentifier x121Address;

	public static readonly DerObjectIdentifier x500UniqueIdentifier;

	/// <summary>
	/// default look up table translating OID values into their common symbols following
	/// the convention in RFC 2253 with a few extras
	/// </summary>
	private static readonly Hashtable<object, object> DefaultSymbols;

	/// <summary>look up table translating common symbols into their OIDS.</summary>
	private static readonly Hashtable<object, object> DefaultLookUp;

	/// <summary>Singleton instance.</summary>
	public static readonly IX500NameStyle Instance;

	protected readonly Hashtable<object, object> defaultLookUp;

	protected readonly Hashtable<object, object> defaultSymbols;

	protected Rfc4519Style() {
		defaultSymbols = AbstractX500NameStyle.CopyHashTable(DefaultSymbols);
		defaultLookUp = AbstractX500NameStyle.CopyHashTable(DefaultLookUp);
	}

	protected override Asn1Encodable EncodeStringValue(DerObjectIdentifier oid, string value) {
		if (oid.Equals(dc)) {
			return new DerIA5String(value);
		}
		else if (oid.Equals(c) || oid.Equals(serialNumber) || oid.Equals(dnQualifier) || oid.Equals(telephoneNumber)) {
			if (oid.Equals(c) && value.Length != 2) {
				// RFC 5280 sec. 4.1.2.4 / X.520: countryName is
				// PrintableString (SIZE (2)). CAB Forum Baseline
				// Requirements 7.1.4.2.1 narrows this to a valid ISO 3166-1
				// alpha-2 code (github #2011).
				throw new System.ArgumentException("country code attribute " + oid.Id + " must be exactly 2 characters per ISO 3166-1 / X.520, got " + value.Length + ": '" + value + "'");
			}
			return new DerPrintableString(value);
		}
		else if (oid.Equals(cn) && value.Length > 64) {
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

	// parse backwards
	public override Rdn[] FromString(string dirName) {
		Rdn[] tmp = IetfUtilities.RDNsFromString(dirName, this);
		Rdn[] res = new Rdn[tmp.Length];
		for (int i = 0; i != tmp.Length; i++) {
			res[res.Length - i - 1] = tmp[i];
		}
		return res;
	}

	// convert in reverse
	public override string ToString(X500Name name) {
		StringBuilder buf = new StringBuilder();
		bool first = true;
		Rdn[] rdns = name.RDNs;
		for (int i = rdns.Length - 1; i >= 0; i--) {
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

	static Rfc4519Style() {
		businessCategory = (new DerObjectIdentifier("2.5.4.15")).Intern();
		c = (new DerObjectIdentifier("2.5.4.6")).Intern();
		cn = (new DerObjectIdentifier("2.5.4.3")).Intern();
		dc = (new DerObjectIdentifier("0.9.2342.19200300.100.1.25")).Intern();
		description = (new DerObjectIdentifier("2.5.4.13")).Intern();
		destinationIndicator = (new DerObjectIdentifier("2.5.4.27")).Intern();
		distinguishedName = (new DerObjectIdentifier("2.5.4.49")).Intern();
		dnQualifier = (new DerObjectIdentifier("2.5.4.46")).Intern();
		enhancedSearchGuide = (new DerObjectIdentifier("2.5.4.47")).Intern();
		facsimileTelephoneNumber = (new DerObjectIdentifier("2.5.4.23")).Intern();
		generationQualifier = (new DerObjectIdentifier("2.5.4.44")).Intern();
		givenName = (new DerObjectIdentifier("2.5.4.42")).Intern();
		houseIdentifier = (new DerObjectIdentifier("2.5.4.51")).Intern();
		initials = (new DerObjectIdentifier("2.5.4.43")).Intern();
		internationalISDNNumber = (new DerObjectIdentifier("2.5.4.25")).Intern();
		l = (new DerObjectIdentifier("2.5.4.7")).Intern();
		member = (new DerObjectIdentifier("2.5.4.31")).Intern();
		name = (new DerObjectIdentifier("2.5.4.41")).Intern();
		o = (new DerObjectIdentifier("2.5.4.10")).Intern();
		ou = (new DerObjectIdentifier("2.5.4.11")).Intern();
		owner = (new DerObjectIdentifier("2.5.4.32")).Intern();
		physicalDeliveryOfficeName = (new DerObjectIdentifier("2.5.4.19")).Intern();
		postalAddress = (new DerObjectIdentifier("2.5.4.16")).Intern();
		postalCode = (new DerObjectIdentifier("2.5.4.17")).Intern();
		postOfficeBox = (new DerObjectIdentifier("2.5.4.18")).Intern();
		preferredDeliveryMethod = (new DerObjectIdentifier("2.5.4.28")).Intern();
		registeredAddress = (new DerObjectIdentifier("2.5.4.26")).Intern();
		roleOccupant = (new DerObjectIdentifier("2.5.4.33")).Intern();
		searchGuide = (new DerObjectIdentifier("2.5.4.14")).Intern();
		seeAlso = (new DerObjectIdentifier("2.5.4.34")).Intern();
		serialNumber = (new DerObjectIdentifier("2.5.4.5")).Intern();
		sn = (new DerObjectIdentifier("2.5.4.4")).Intern();
		st = (new DerObjectIdentifier("2.5.4.8")).Intern();
		street = (new DerObjectIdentifier("2.5.4.9")).Intern();
		telephoneNumber = (new DerObjectIdentifier("2.5.4.20")).Intern();
		teletexTerminalIdentifier = (new DerObjectIdentifier("2.5.4.22")).Intern();
		telexNumber = (new DerObjectIdentifier("2.5.4.21")).Intern();
		title = (new DerObjectIdentifier("2.5.4.12")).Intern();
		uid = (new DerObjectIdentifier("0.9.2342.19200300.100.1.1")).Intern();
		uniqueMember = (new DerObjectIdentifier("2.5.4.50")).Intern();
		userPassword = (new DerObjectIdentifier("2.5.4.35")).Intern();
		x121Address = (new DerObjectIdentifier("2.5.4.24")).Intern();
		x500UniqueIdentifier = (new DerObjectIdentifier("2.5.4.45")).Intern();
		DefaultSymbols = new Hashtable<object, object>();
		DefaultLookUp = new Hashtable<object, object>();
		{
			DefaultSymbols.Put(businessCategory, "businessCategory");
			DefaultSymbols.Put(c, "c");
			DefaultSymbols.Put(cn, "cn");
			DefaultSymbols.Put(dc, "dc");
			DefaultSymbols.Put(description, "description");
			DefaultSymbols.Put(destinationIndicator, "destinationIndicator");
			DefaultSymbols.Put(distinguishedName, "distinguishedName");
			DefaultSymbols.Put(dnQualifier, "dnQualifier");
			DefaultSymbols.Put(enhancedSearchGuide, "enhancedSearchGuide");
			DefaultSymbols.Put(facsimileTelephoneNumber, "facsimileTelephoneNumber");
			DefaultSymbols.Put(generationQualifier, "generationQualifier");
			DefaultSymbols.Put(givenName, "givenName");
			DefaultSymbols.Put(houseIdentifier, "houseIdentifier");
			DefaultSymbols.Put(initials, "initials");
			DefaultSymbols.Put(internationalISDNNumber, "internationalISDNNumber");
			DefaultSymbols.Put(l, "l");
			DefaultSymbols.Put(member, "member");
			DefaultSymbols.Put(name, "name");
			DefaultSymbols.Put(o, "o");
			DefaultSymbols.Put(ou, "ou");
			DefaultSymbols.Put(owner, "owner");
			DefaultSymbols.Put(physicalDeliveryOfficeName, "physicalDeliveryOfficeName");
			DefaultSymbols.Put(postalAddress, "postalAddress");
			DefaultSymbols.Put(postalCode, "postalCode");
			DefaultSymbols.Put(postOfficeBox, "postOfficeBox");
			DefaultSymbols.Put(preferredDeliveryMethod, "preferredDeliveryMethod");
			DefaultSymbols.Put(registeredAddress, "registeredAddress");
			DefaultSymbols.Put(roleOccupant, "roleOccupant");
			DefaultSymbols.Put(searchGuide, "searchGuide");
			DefaultSymbols.Put(seeAlso, "seeAlso");
			DefaultSymbols.Put(serialNumber, "serialNumber");
			DefaultSymbols.Put(sn, "sn");
			DefaultSymbols.Put(st, "st");
			DefaultSymbols.Put(street, "street");
			DefaultSymbols.Put(telephoneNumber, "telephoneNumber");
			DefaultSymbols.Put(teletexTerminalIdentifier, "teletexTerminalIdentifier");
			DefaultSymbols.Put(telexNumber, "telexNumber");
			DefaultSymbols.Put(title, "title");
			DefaultSymbols.Put(uid, "uid");
			DefaultSymbols.Put(uniqueMember, "uniqueMember");
			DefaultSymbols.Put(userPassword, "userPassword");
			DefaultSymbols.Put(x121Address, "x121Address");
			DefaultSymbols.Put(x500UniqueIdentifier, "x500UniqueIdentifier");
			DefaultLookUp.Put("businesscategory", businessCategory);
			DefaultLookUp.Put("c", c);
			DefaultLookUp.Put("cn", cn);
			DefaultLookUp.Put("dc", dc);
			DefaultLookUp.Put("description", description);
			DefaultLookUp.Put("destinationindicator", destinationIndicator);
			DefaultLookUp.Put("distinguishedname", distinguishedName);
			DefaultLookUp.Put("dnqualifier", dnQualifier);
			DefaultLookUp.Put("dn", dnQualifier);
			DefaultLookUp.Put("dnq", dnQualifier);
			DefaultLookUp.Put("enhancedsearchguide", enhancedSearchGuide);
			DefaultLookUp.Put("facsimiletelephonenumber", facsimileTelephoneNumber);
			DefaultLookUp.Put("generationqualifier", generationQualifier);
			DefaultLookUp.Put("givenname", givenName);
			DefaultLookUp.Put("houseidentifier", houseIdentifier);
			DefaultLookUp.Put("initials", initials);
			DefaultLookUp.Put("internationalisdnnumber", internationalISDNNumber);
			DefaultLookUp.Put("l", l);
			DefaultLookUp.Put("member", member);
			DefaultLookUp.Put("name", name);
			DefaultLookUp.Put("o", o);
			DefaultLookUp.Put("ou", ou);
			DefaultLookUp.Put("owner", owner);
			DefaultLookUp.Put("physicaldeliveryofficename", physicalDeliveryOfficeName);
			DefaultLookUp.Put("postaladdress", postalAddress);
			DefaultLookUp.Put("postalcode", postalCode);
			DefaultLookUp.Put("postofficebox", postOfficeBox);
			DefaultLookUp.Put("preferreddeliverymethod", preferredDeliveryMethod);
			DefaultLookUp.Put("registeredaddress", registeredAddress);
			DefaultLookUp.Put("roleoccupant", roleOccupant);
			DefaultLookUp.Put("searchguide", searchGuide);
			DefaultLookUp.Put("seealso", seeAlso);
			DefaultLookUp.Put("serialnumber", serialNumber);
			DefaultLookUp.Put("sn", sn);
			DefaultLookUp.Put("st", st);
			// Microsoft CertNameToStr emits "S" for stateOrProvinceName (2.5.4.8)
			// rather than the RFC 2253/4514 short form "ST"; accept it on parse.
			DefaultLookUp.Put("s", st);
			DefaultLookUp.Put("street", street);
			DefaultLookUp.Put("telephonenumber", telephoneNumber);
			DefaultLookUp.Put("teletexterminalidentifier", teletexTerminalIdentifier);
			DefaultLookUp.Put("telexnumber", telexNumber);
			DefaultLookUp.Put("title", title);
			DefaultLookUp.Put("uid", uid);
			DefaultLookUp.Put("uniquemember", uniqueMember);
			DefaultLookUp.Put("userpassword", userPassword);
			DefaultLookUp.Put("x121address", x121Address);
			DefaultLookUp.Put("x500uniqueidentifier", x500UniqueIdentifier);
			// TODO: need to add correct matching for equality comparisons.
		}
		Instance = new Rfc4519Style();
	}
}
