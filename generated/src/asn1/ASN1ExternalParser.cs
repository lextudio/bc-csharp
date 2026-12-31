namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Parser DER EXTERNAL tagged objects.</summary>
public partial interface IAsn1ExternalParser : IAsn1Convertible, IInMemoryRepresentable {
	/// <summary>Read the next object in the parser.</summary>
	/// <returns>an ASN1Encodable</returns>
	/// <remarks>Throws <c>IOException</c> on a parsing or decoding error.</remarks>
	IAsn1Convertible ReadObject();
}
