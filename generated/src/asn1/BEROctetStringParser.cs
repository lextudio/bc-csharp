namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/// <summary>A parser for indefinite-length OCTET STRINGs.</summary>
public partial class BerOctetStringParser : IAsn1OctetStringParser {
	private Asn1StreamParser _parser;

	internal BerOctetStringParser(Asn1StreamParser parser) {
		_parser = parser;
	}

	/// <summary>Return an InputStream representing the contents of the OCTET STRING.</summary>
	/// <value>an InputStream with its source as the OCTET STRING content.</value>
	public virtual System.IO.Stream OctetStream {
		get {
			return new ConstructedOctetStream(_parser);
		}
	}

	/// <summary>Return an in-memory, encodable, representation of the OCTET STRING.</summary>
	/// <returns>a BEROctetString.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the data.</remarks>
	public virtual Asn1Object GetLoadedObject() {
		return Parse(_parser);
	}

	/// <summary>Return an BEROctetString representing this parser and its contents.</summary>
	/// <returns>an BEROctetString</returns>
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException("IOException converting stream to byte array: " + e.Message, e);
		}
	}

	internal static BerOctetString Parse(Asn1StreamParser sp) {
		return new BerOctetString(Streams.ReadAll(new ConstructedOctetStream(sp)));
	}
}
