namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Interface for the parsing of a generic tagged ASN.1 object.</summary>
public partial interface IAsn1TaggedObjectParser : IAsn1Convertible, IInMemoryRepresentable {
	/// <summary>Return the tag class associated with this object.</summary>
	/// <returns>the tag class.</returns>
	int TagClass { get; }

	/// <summary>Return the tag number associated with this object.</summary>
	/// <returns>the tag number.</returns>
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

	/// <summary>
	/// Needed for open types, until we have better type-guided parsing support. Use sparingly for other
	/// purposes, and prefer <see cref="Asn1TaggedObjectParser.ParseExplicitBaseTagged"/> or <see cref="Asn1TaggedObjectParser.ParseBaseUniversal"/>
	/// where possible. Before using, check for matching tag <see cref="Asn1TaggedObjectParser.TagClass">class</see> and
	/// <see cref="Asn1TaggedObjectParser.TagNo">number</see>.
	/// </summary>
	IAsn1Convertible ParseExplicitBaseObject();

	IAsn1TaggedObjectParser ParseExplicitBaseTagged();

	IAsn1TaggedObjectParser ParseImplicitBaseTagged(int baseTagClass, int baseTagNo);
}
