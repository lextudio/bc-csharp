namespace Org.BouncyCastle.Asn1.X500;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * This interface provides a profile to conform to when
 * DNs are being converted into strings and back. The idea being that we'll be able to deal with
 * the number of standard ways the fields in a DN should be
 * encoded into their ASN.1 counterparts - a number that is rapidly approaching the
 * number of machines on the internet.
 */
public partial interface IX500NameStyle {
	/*
	 * Convert the passed in String value into the appropriate ASN.1
	 * encoded object.
	 *
	 * @param oid the OID associated with the value in the DN.
	 * @param value the value of the particular DN component.
	 * @return the ASN.1 equivalent for the value.
	 */
	Asn1Encodable StringToValue(DerObjectIdentifier oid, string value);

	/*
	 * Return the OID associated with the passed in name.
	 *
	 * @param attrName the string to match.
	 * @return an OID
	 */
	DerObjectIdentifier AttrNameToOID(string attrName);

	/*
	 * Return an array of RDN generated from the passed in String.
	 * @param dirName  the String representation.
	 * @return  an array of corresponding RDNs.
	 */
	Rdn[] FromString(string dirName);

	/*
	 * Return true if the two names are equal.
	 *
	 * @param name1 first name for comparison.
	 * @param name2 second name for comparison.
	 * @return true if name1 = name 2, false otherwise.
	 */
	bool AreEqual(X500Name name1, X500Name name2);

	/*
	 * Calculate a hashCode for the passed in name.
	 *
	 * @param name the name the hashCode is required for.
	 * @return the calculated hashCode.
	 */
	int CalculateHashCode(X500Name name);

	/*
	 * Convert the passed in X500Name to a String.
	 * @param name the name to convert.
	 * @return a String representation.
	 */
	string ToString(X500Name name);

	/*
	 * Return the display name for toString() associated with the OID.
	 *
	 * @param oid  the OID of interest.
	 * @return the name displayed in toString(), null if no mapping provided.
	 */
	string OidToDisplayName(DerObjectIdentifier oid);

	/*
	 * Return the acceptable names in a String DN that map to OID.
	 *
	 * @param oid  the OID of interest.
	 * @return an array of String aliases for the OID, zero length if there are none.
	 */
	string[] OidToAttrNames(DerObjectIdentifier oid);
}
