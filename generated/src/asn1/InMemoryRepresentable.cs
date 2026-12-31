namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Interface implemented by objects that can be converted from streaming to in-memory objects.</summary>
public partial interface IInMemoryRepresentable {
	/// <summary>Get the in-memory representation of the ASN.1 object.</summary>
	/// <returns>an ASN1Primitive representing the loaded object.</returns>
	/// <remarks>Throws <c>IOException</c> for bad input data.</remarks>
	Asn1Object GetLoadedObject();
}

public sealed class IInMemoryRepresentableLambda(System.Func<Asn1Object> body) : IInMemoryRepresentable {
	public Asn1Object GetLoadedObject() {
		return body();
	}
}
