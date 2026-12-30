namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Interface implemented by objects that can be converted from streaming to in-memory objects.
 */
public partial interface IInMemoryRepresentable {
	/*
	 * Get the in-memory representation of the ASN.1 object.
	 * @return an ASN1Primitive representing the loaded object.
	 * @throws IOException for bad input data.
	 */
	Asn1Object GetLoadedObject();
}

public sealed class IInMemoryRepresentableLambda(System.Func<Asn1Object> body) : IInMemoryRepresentable {
	public Asn1Object GetLoadedObject() {
		return body();
	}
}
