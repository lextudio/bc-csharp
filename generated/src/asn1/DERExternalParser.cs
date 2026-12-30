namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Parser DER EXTERNAL tagged objects.
 */
public partial class DerExternalParser : IAsn1ExternalParser {
	private Asn1StreamParser _parser;

	/*
	 * Base constructor.
	 *
	 * @param parser the underlying parser to read the DER EXTERNAL from.
	 */
	public DerExternalParser(Asn1StreamParser parser) {
		this._parser = parser;
	}

	public virtual IAsn1Convertible ReadObject() {
		return _parser.ReadObject();
	}

	/*
	 * Return an in-memory, encodable, representation of the EXTERNAL object.
	 *
	 * @return a DERExternal.
	 * @throws IOException if there is an issue loading the data.
	 */
	public virtual Asn1Object GetLoadedObject() {
		return Parse(_parser);
	}

	/*
	 * Return an DERExternal representing this parser and its contents.
	 *
	 * @return an DERExternal
	 */
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException ioe) {
			throw new Asn1ParsingException("unable to get DER object", ioe);
		}
		catch (System.ArgumentException ioe) {
			throw new Asn1ParsingException("unable to get DER object", ioe);
		}
	}

	internal static DLExternal Parse(Asn1StreamParser sp) {
		Asn1Sequence seq = new DLSequence(sp.ReadVector());
		try {
			return DLExternal.FromSequence(seq);
		}
		catch (System.ArgumentException e) {
			throw new Asn1Exception("corrupted stream detected", e);
		}
		catch (System.InvalidOperationException e) {
			throw new Asn1Exception("corrupted stream detected", e);
		}
	}
}
