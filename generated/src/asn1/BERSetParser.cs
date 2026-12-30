namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Parser for indefinite-length SETs.
 */
public partial class BerSetParser : Asn1SetParser {
	private Asn1StreamParser _parser;

	internal BerSetParser(Asn1StreamParser parser) {
		this._parser = parser;
	}

	/*
	 * Read the next object in the SET.
	 *
	 * @return the next object in the SET, null if there are no more.
	 * @throws IOException if there is an issue reading the underlying stream.
	 */
	public virtual IAsn1Convertible ReadObject() {
		return _parser.ReadObject();
	}

	/*
	 * Return an in-memory, encodable, representation of the SET.
	 *
	 * @return a BERSet.
	 * @throws IOException if there is an issue loading the data.
	 */
	public virtual Asn1Object GetLoadedObject() {
		return Parse(_parser);
	}

	/*
	 * Return an BERSet representing this parser and its contents.
	 *
	 * @return an BERSet
	 */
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
