namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Parser class for DL SETs.</summary>
public partial class DLSetParser : IAsn1SetParser {
	private Asn1StreamParser _parser;

	internal DLSetParser(Asn1StreamParser parser) {
		this._parser = parser;
	}

	/// <summary>Return the next object in the SET.</summary>
	/// <returns>next object in SET.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the object.</remarks>
	public virtual IAsn1Convertible ReadObject() {
		return _parser.ReadObject();
	}

	/// <summary>Return an in memory, encodable, representation of the SET.</summary>
	/// <returns>a DLSet.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the data.</remarks>
	public virtual Asn1Object GetLoadedObject() {
		return DLFactory.CreateSet(_parser.ReadVector());
	}

	/// <summary>Return a DLSet representing this parser and its contents.</summary>
	/// <returns>a DLSet</returns>
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException(e.Message, e);
		}
	}
}
