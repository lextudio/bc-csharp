namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * A basic parser for a SEQUENCE object
 */
public partial interface Asn1SequenceParser : IAsn1Convertible, IInMemoryRepresentable {
	/*
	 * Read the next object from the underlying object representing a SEQUENCE.
	 *
	 * @throws IOException for bad input stream.
	 * @return the next object, null if we are at the end.
	 */
	IAsn1Convertible ReadObject();
}
