namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Interface for the parsing of a generic tagged ASN.1 object.
 */
public partial interface Asn1TaggedObjectParser : IAsn1Convertible, IInMemoryRepresentable {
	/*
	 * Return the tag class associated with this object.
	 *
	 * @return the tag class.
	 */
	int TagClass { get; }

	/*
	 * Return the tag number associated with this object.
	 *
	 * @return the tag number.
	 */
	int TagNo { get; }

	bool HasContextTag() {
		throw new System.NotSupportedException();
	}

	bool HasContextTag(int tagNo);

	bool HasTag(int tagClass, int tagNo);

	bool HasTagClass(int tagClass) {
		throw new System.NotSupportedException();
	}

	IAsn1Convertible ParseBaseUniversal(bool declaredExplicit, int baseTagNo);

	/*
	 * Needed for open types, until we have better type-guided parsing support. Use sparingly for other
	 * purposes, and prefer {@link #parseExplicitBaseTagged()} or {@link #parseBaseUniversal(boolean, int)}
	 * where possible. Before using, check for matching tag {@link #getTagClass() class} and
	 * {@link #getTagNo() number}.
	 */
	IAsn1Convertible ParseExplicitBaseObject();

	Asn1TaggedObjectParser ParseExplicitBaseTagged();

	Asn1TaggedObjectParser ParseImplicitBaseTagged(int baseTagClass, int baseTagNo);
}
