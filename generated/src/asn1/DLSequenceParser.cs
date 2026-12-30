namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/*
 * Parser class for DL SEQUENCEs.
 */
public partial class DLSequenceParser : Asn1SequenceParser {
	private Asn1StreamParser _parser;

	internal DLSequenceParser(Asn1StreamParser parser) {
		this._parser = parser;
	}

	/*
	 * Return the next object in the SEQUENCE.
	 *
	 * @return next object in SEQUENCE.
	 * @throws IOException if there is an issue loading the object.
	 */
	public virtual IAsn1Convertible ReadObject() {
		return _parser.ReadObject();
	}

	/*
	 * Return an in memory, encodable, representation of the SEQUENCE.
	 *
	 * @return a DLSequence.
	 * @throws IOException if there is an issue loading the data.
	 */
	public virtual Asn1Object GetLoadedObject() {
		return DLFactory.CreateSequence(_parser.ReadVector());
	}

	/*
	 * Return a DLSequence representing this parser and its contents.
	 *
	 * @return a DLSequence.
	 */
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException(e.Message, e);
		}
	}
}
