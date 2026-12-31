namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Parser for definite-length tagged objects.</summary>
internal partial class DLTaggedObjectParser : BerTaggedObjectParser {
	private readonly bool m_constructed;

	internal DLTaggedObjectParser(int tagClass, int tagNo, bool constructed, Asn1StreamParser parser) : base(tagClass, tagNo, parser) {
		m_constructed = constructed;
	}

	/// <summary>Return an in-memory, encodable, representation of the tagged object.</summary>
	/// <returns>an ASN1TaggedObject.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the data.</remarks>
	public override Asn1Object GetLoadedObject() {
		return m_parser.LoadTaggedDL(m_tagClass, m_tagNo, m_constructed);
	}

	public override IAsn1Convertible ParseBaseUniversal(bool declaredExplicit, int baseTagNo) {
		if (declaredExplicit) {
			return CheckConstructed().ParseObject(baseTagNo);
		}
		return m_constructed ? m_parser.ParseImplicitConstructedDL(baseTagNo) : m_parser.ParseImplicitPrimitive(baseTagNo);
	}

	public override IAsn1Convertible ParseExplicitBaseObject() {
		return CheckConstructed().ReadObject();
	}

	public override IAsn1TaggedObjectParser ParseExplicitBaseTagged() {
		return CheckConstructed().ParseTaggedObject();
	}

	public override IAsn1TaggedObjectParser ParseImplicitBaseTagged(int baseTagClass, int baseTagNo) {
		return new DLTaggedObjectParser(baseTagClass, baseTagNo, m_constructed, m_parser);
	}

	private Asn1StreamParser CheckConstructed() {
		if (!m_constructed) {
			throw new System.IO.IOException("Explicit tags must be constructed (see X.690 8.14.2)");
		}
		return m_parser;
	}
}
