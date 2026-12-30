namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Parser DER EXTERNAL tagged objects.
 */
public partial interface IAsn1ExternalParser : IAsn1Convertible, IInMemoryRepresentable {
	/*
	 * Read the next object in the parser.
	 *
	 * @return an ASN1Encodable
	 * @throws IOException on a parsing or decoding error.
	 */
	IAsn1Convertible ReadObject();
}
