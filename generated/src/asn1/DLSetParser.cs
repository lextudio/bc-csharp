namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Parser class for DL SETs.
 */
public partial class DLSetParser : Asn1SetParser {
	private Asn1StreamParser _parser;

	internal DLSetParser(Asn1StreamParser parser) {
		this._parser = parser;
	}

	/*
	 * Return the next object in the SET.
	 *
	 * @return next object in SET.
	 * @throws IOException if there is an issue loading the object.
	 */
	public virtual IAsn1Convertible ReadObject() {
		return _parser.ReadObject();
	}

	/*
	 * Return an in memory, encodable, representation of the SET.
	 *
	 * @return a DLSet.
	 * @throws IOException if there is an issue loading the data.
	 */
	public virtual Asn1Object GetLoadedObject() {
		return DLFactory.CreateSet(_parser.ReadVector());
	}

	/*
	 * Return a DLSet representing this parser and its contents.
	 *
	 * @return a DLSet
	 */
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException(e.Message, e);
		}
	}
}
