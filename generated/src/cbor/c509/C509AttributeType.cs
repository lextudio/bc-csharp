namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using BCStyle = Org.BouncyCastle.Asn1.X500.Style.BCStyle;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Longs = Org.BouncyCastle.Utilities.Longs;

/// <summary>
/// The C509 RDN Attributes Registry, Section 8.6 of draft-ietf-cose-cbor-encoded-cert-21.
/// Registered values are integers in the range 0 to 2^63 - 1.
/// </summary>
/// <remarks>
/// In an int-coded RDN attribute the absolute value of the int is the registered
/// attribute value and the sign carries the DER string type: positive for utf8String,
/// negative for printableString. Attributes whose ASN.1 type is always IA5String
/// (emailAddress and domainComponent) are represented with a non-negative int
/// (Section 3.1.4).
/// </remarks>
public sealed partial class C509AttributeType {
	/// <summary>Email Address (1.2.840.113549.1.9.1), always IA5String.</summary>
	public const int EmailAddress = 0;

	/// <summary>Common Name (2.5.4.3).</summary>
	public const int CommonName = 1;

	/// <summary>Surname (2.5.4.4).</summary>
	public const int Surname = 2;

	/// <summary>Serial Number (2.5.4.5).</summary>
	public const int SerialNumber = 3;

	/// <summary>Country (2.5.4.6).</summary>
	public const int Country = 4;

	/// <summary>Locality (2.5.4.7).</summary>
	public const int Locality = 5;

	/// <summary>State or Province (2.5.4.8).</summary>
	public const int StateOrProvince = 6;

	/// <summary>Street Address (2.5.4.9).</summary>
	public const int StreetAddress = 7;

	/// <summary>Organization (2.5.4.10).</summary>
	public const int Organization = 8;

	/// <summary>Organizational Unit (2.5.4.11).</summary>
	public const int OrganizationalUnit = 9;

	/// <summary>Title (2.5.4.12).</summary>
	public const int Title = 10;

	/// <summary>Business Category (2.5.4.15).</summary>
	public const int BusinessCategory = 11;

	/// <summary>Postal Code (2.5.4.17).</summary>
	public const int PostalCode = 12;

	/// <summary>Given Name (2.5.4.42).</summary>
	public const int GivenName = 13;

	/// <summary>Initials (2.5.4.43).</summary>
	public const int Initials = 14;

	/// <summary>Generation Qualifier (2.5.4.44).</summary>
	public const int GenerationQualifier = 15;

	/// <summary>DN Qualifier (2.5.4.46).</summary>
	public const int DnQualifier = 16;

	/// <summary>Pseudonym (2.5.4.65).</summary>
	public const int Pseudonym = 17;

	/// <summary>Organization Identifier (2.5.4.97).</summary>
	public const int OrganizationIdentifier = 18;

	/// <summary>Jurisdiction Locality Name (1.3.6.1.4.1.311.60.2.1.1).</summary>
	public const int JurisdictionLocalityName = 19;

	/// <summary>Jurisdiction State or Province (1.3.6.1.4.1.311.60.2.1.2).</summary>
	public const int JurisdictionStateOrProvince = 20;

	/// <summary>Jurisdiction Country Name (1.3.6.1.4.1.311.60.2.1.3).</summary>
	public const int JurisdictionCountryName = 21;

	/// <summary>Domain Component (0.9.2342.19200300.100.1.25), always IA5String.</summary>
	public const int DomainComponent = 22;

	/// <summary>Name (2.5.4.41).</summary>
	public const int Name = 25;

	/// <summary>Telephone Number (2.5.4.20).</summary>
	public const int TelephoneNumber = 26;

	/// <summary>Directory Management Domain Name (2.5.4.54).</summary>
	public const int DmdName = 27;

	/// <summary>userid (0.9.2342.19200300.100.1.1).</summary>
	public const int Uid = 28;

	/// <summary>Unstructured Name (1.2.840.113549.1.9.2).</summary>
	public const int UnstructuredName = 29;

	/// <summary>Unstructured Address (1.2.840.113549.1.9.8).</summary>
	public const int UnstructuredAddress = 30;

	private static readonly Map<long?, DerObjectIdentifier> codeToOid;

	private static readonly Map<DerObjectIdentifier, long?> oidToCode;

	private static void Register(long code, DerObjectIdentifier oid) {
		long? boxed = Longs.ValueOf(code);
		if (codeToOid.Put(boxed, oid) != null || oidToCode.Put(oid, boxed) != null) {
			throw new System.InvalidOperationException("duplicate registry entry: " + code);
		}
	}

	/// <summary>
	/// Return the attribute type object identifier a registered value stands for, or
	/// null if the value is not registered.
	/// </summary>
	public static DerObjectIdentifier GetOID(long value) {
		return codeToOid.Get(Longs.ValueOf(value));
	}

	/// <summary>
	/// Return the registered value for an attribute type object identifier, or null if
	/// it is not registered.
	/// </summary>
	public static long? GetValue(DerObjectIdentifier oid) {
		return oidToCode.Get(oid);
	}

	/// <summary>
	/// Return true if the registered value is one whose attribute is always of type
	/// IA5String (emailAddress, domainComponent), unambiguously represented using a
	/// non-negative int per Section 3.1.4.
	/// </summary>
	public static bool IsAlwaysIA5String(long value) {
		return value == EmailAddress || value == DomainComponent;
	}

	private C509AttributeType() {
	}

	static C509AttributeType() {
		codeToOid = new HashMap<long?, DerObjectIdentifier>();
		oidToCode = new HashMap<DerObjectIdentifier, long?>();
		{
			Register(EmailAddress, BCStyle.EmailAddress);
			Register(CommonName, BCStyle.Cn);
			Register(Surname, BCStyle.Surname);
			Register(SerialNumber, BCStyle.Serialnumber);
			Register(Country, BCStyle.C);
			Register(Locality, BCStyle.L);
			Register(StateOrProvince, BCStyle.St);
			Register(StreetAddress, BCStyle.Street);
			Register(Organization, BCStyle.O);
			Register(OrganizationalUnit, BCStyle.Ou);
			Register(Title, BCStyle.T);
			Register(BusinessCategory, BCStyle.BusinessCategory);
			Register(PostalCode, BCStyle.PostalCode);
			Register(GivenName, BCStyle.Givenname);
			Register(Initials, BCStyle.Initials);
			Register(GenerationQualifier, BCStyle.Generation);
			Register(DnQualifier, BCStyle.DnQualifier);
			Register(Pseudonym, BCStyle.Pseudonym);
			Register(OrganizationIdentifier, BCStyle.OrganizationIdentifier);
			Register(JurisdictionLocalityName, BCStyle.JurisdictionL);
			Register(JurisdictionStateOrProvince, BCStyle.JurisdictionSt);
			Register(JurisdictionCountryName, BCStyle.JurisdictionC);
			Register(DomainComponent, BCStyle.Dc);
			Register(Name, BCStyle.Name);
			Register(TelephoneNumber, BCStyle.TelephoneNumber);
			Register(DmdName, BCStyle.DmdName);
			Register(Uid, BCStyle.Uid);
			Register(UnstructuredName, BCStyle.UnstructuredName);
			Register(UnstructuredAddress, BCStyle.UnstructuredAddress);
		}
	}
}
