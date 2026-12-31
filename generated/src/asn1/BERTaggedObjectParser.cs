namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Parser for indefinite-length tagged objects.</summary>
internal partial class BerTaggedObjectParser : IAsn1TaggedObjectParser {
	internal readonly int m_tagClass;

	internal readonly int m_tagNo;

	internal readonly Asn1StreamParser m_parser;

	internal BerTaggedObjectParser(int tagClass, int tagNo, Asn1StreamParser parser) {
		m_tagClass = tagClass;
		m_tagNo = tagNo;
		m_parser = parser;
	}

	public virtual int TagClass {
		get {
			return m_tagClass;
		}
	}

	public virtual int TagNo {
		get {
			return m_tagNo;
		}
	}

	public virtual bool HasContextTag() {
		return this.m_tagClass == IBerTags.ContextSpecific;
	}

	public virtual bool HasContextTag(int tagNo) {
		return this.m_tagClass == IBerTags.ContextSpecific && this.m_tagNo == tagNo;
	}

	public virtual bool HasTag(int tagClass, int tagNo) {
		return this.m_tagClass == tagClass && this.m_tagNo == tagNo;
	}

	public virtual bool HasTagClass(int tagClass) {
		return this.m_tagClass == tagClass;
	}

	/// <summary>Return an in-memory, encodable, representation of the tagged object.</summary>
	/// <returns>an ASN1TaggedObject.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the data.</remarks>
	public virtual Asn1Object GetLoadedObject() {
		return m_parser.LoadTaggedIL(m_tagClass, m_tagNo);
	}

	public virtual IAsn1Convertible ParseBaseUniversal(bool declaredExplicit, int baseTagNo) {
		if (declaredExplicit) {
			return m_parser.ParseObject(baseTagNo);
		}
		return m_parser.ParseImplicitConstructedIL(baseTagNo);
	}

	public virtual IAsn1Convertible ParseExplicitBaseObject() {
		return m_parser.ReadObject();
	}

	public virtual IAsn1TaggedObjectParser ParseExplicitBaseTagged() {
		return m_parser.ParseTaggedObject();
	}

	public virtual IAsn1TaggedObjectParser ParseImplicitBaseTagged(int baseTagClass, int baseTagNo) {
		return new BerTaggedObjectParser(baseTagClass, baseTagNo, m_parser);
	}

	/// <summary>Return an ASN1TaggedObject representing this parser and its contents.</summary>
	/// <returns>an ASN1TaggedObject</returns>
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException(e.Message);
		}
	}
}
