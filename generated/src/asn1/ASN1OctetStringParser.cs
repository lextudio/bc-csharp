namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>A basic parser for an OCTET STRING object</summary>
public partial interface IAsn1OctetStringParser : IAsn1Convertible, IInMemoryRepresentable {
	/// <summary>Return the content of the OCTET STRING as an InputStream.</summary>
	/// <value>an InputStream representing the OCTET STRING's content.</value>
	System.IO.Stream OctetStream { get; }
}
