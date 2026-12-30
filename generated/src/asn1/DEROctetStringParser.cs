namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Parser for DER encoded OCTET STRINGS
 */
public partial class DerOctetStringParser : Asn1OctetStringParser {
	private DefiniteLengthInputStream stream;

	internal DerOctetStringParser(DefiniteLengthInputStream stream) {
		this.stream = stream;
	}

	/*
	 * Return an InputStream representing the contents of the OCTET STRING.
	 *
	 * @return an InputStream with its source as the OCTET STRING content.
	 */
	public virtual System.IO.Stream GetOctetStream() {
		return stream;
	}

	/*
	 * Return an in-memory, encodable, representation of the OCTET STRING.
	 *
	 * @return a DEROctetString.
	 * @throws IOException if there is an issue loading the data.
	 */
	public virtual Asn1Object GetLoadedObject() {
		return new DerOctetString(stream.ToByteArray());
	}

	/*
	 * Return an DEROctetString representing this parser and its contents.
	 *
	 * @return an DEROctetString
	 */
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException("IOException converting stream to byte array: " + e.Message, e);
		}
	}
}
