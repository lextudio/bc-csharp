namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * A basic parser for an OCTET STRING object
 */
public partial interface Asn1OctetStringParser : IAsn1Convertible, IInMemoryRepresentable {
	/*
	 * Return the content of the OCTET STRING as an InputStream.
	 *
	 * @return an InputStream representing the OCTET STRING's content.
	 */
	System.IO.Stream GetOctetStream();
}
