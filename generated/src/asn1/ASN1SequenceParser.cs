namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>A basic parser for a SEQUENCE object</summary>
public partial interface IAsn1SequenceParser : IAsn1Convertible, IInMemoryRepresentable {
	/// <summary>Read the next object from the underlying object representing a SEQUENCE.</summary>
	/// <returns>the next object, null if we are at the end.</returns>
	/// <remarks>Throws <c>IOException</c> for bad input stream.</remarks>
	IAsn1Convertible ReadObject();
}
