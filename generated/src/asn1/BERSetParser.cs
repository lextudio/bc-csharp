namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Parser for indefinite-length SETs.</summary>
public partial class BerSetParser : IAsn1SetParser {
	private Asn1StreamParser _parser;

	internal BerSetParser(Asn1StreamParser parser) {
		this._parser = parser;
	}

	/// <summary>Read the next object in the SET.</summary>
	/// <returns>the next object in the SET, null if there are no more.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue reading the underlying stream.</remarks>
	public virtual IAsn1Convertible ReadObject() {
		return _parser.ReadObject();
	}

	/// <summary>Return an in-memory, encodable, representation of the SET.</summary>
	/// <returns>a BERSet.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the data.</remarks>
	public virtual Asn1Object GetLoadedObject() {
		return Parse(_parser);
	}

	/// <summary>Return an BERSet representing this parser and its contents.</summary>
	/// <returns>an BERSet</returns>
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException(e.Message, e);
		}
	}

	internal static BerSet Parse(Asn1StreamParser sp) {
		return new BerSet(sp.ReadVector());
	}
}
