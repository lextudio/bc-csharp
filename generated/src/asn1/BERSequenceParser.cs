namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/*
 * Parser for indefinite-length SEQUENCEs.
 */
public partial class BerSequenceParser : Asn1SequenceParser {
	private Asn1StreamParser _parser;

	internal BerSequenceParser(Asn1StreamParser parser) {
		this._parser = parser;
	}

	/*
	 * Read the next object in the SEQUENCE.
	 *
	 * @return the next object in the SEQUENCE, null if there are no more.
	 * @throws IOException if there is an issue reading the underlying stream.
	 */
	public virtual IAsn1Convertible ReadObject() {
		return _parser.ReadObject();
	}

	/*
	 * Return an in-memory, encodable, representation of the SEQUENCE.
	 *
	 * @return a BERSequence.
	 * @throws IOException if there is an issue loading the data.
	 */
	public virtual Asn1Object GetLoadedObject() {
		return Parse(_parser);
	}

	/*
	 * Return an BERSequence representing this parser and its contents.
	 *
	 * @return an BERSequence
	 */
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException(e.Message, e);
		}
	}

	internal static BerSequence Parse(Asn1StreamParser sp) {
		return new BerSequence(sp.ReadVector());
	}
}
