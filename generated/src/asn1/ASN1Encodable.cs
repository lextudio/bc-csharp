namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Basic interface to produce serialisers for ASN.1 encodings.</summary>
public partial interface IAsn1Convertible {
	/// <summary>Return an object, possibly constructed, of ASN.1 primitives</summary>
	/// <returns>an ASN.1 primitive.</returns>
	Asn1Object ToAsn1Object();
}

public sealed class IAsn1ConvertibleLambda(System.Func<Asn1Object> body) : IAsn1Convertible {
	public Asn1Object ToAsn1Object() {
		return body();
	}
}
