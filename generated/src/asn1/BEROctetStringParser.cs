namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/*
 * A parser for indefinite-length OCTET STRINGs.
 */
public partial class BerOctetStringParser : Asn1OctetStringParser {
	private Asn1StreamParser _parser;

	internal BerOctetStringParser(Asn1StreamParser parser) {
		_parser = parser;
	}

	/*
	 * Return an InputStream representing the contents of the OCTET STRING.
	 *
	 * @return an InputStream with its source as the OCTET STRING content.
	 */
	public virtual System.IO.Stream GetOctetStream() {
		return new ConstructedOctetStream(_parser);
	}

	/*
	 * Return an in-memory, encodable, representation of the OCTET STRING.
	 *
	 * @return a BEROctetString.
	 * @throws IOException if there is an issue loading the data.
	 */
	public virtual Asn1Object GetLoadedObject() {
		return Parse(_parser);
	}

	/*
	 * Return an BEROctetString representing this parser and its contents.
	 *
	 * @return an BEROctetString
	 */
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
