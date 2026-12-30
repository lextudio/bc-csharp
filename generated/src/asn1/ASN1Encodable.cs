namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Basic interface to produce serialisers for ASN.1 encodings.
 */
public partial interface IAsn1Convertible {
	/*
	 * Return an object, possibly constructed, of ASN.1 primitives
	 * @return an ASN.1 primitive.
	 */
	Asn1Object ToAsn1Object();
}

public sealed class IAsn1ConvertibleLambda(System.Func<Asn1Object> body) : IAsn1Convertible {
	public Asn1Object ToAsn1Object() {
		return body();
	}
}
