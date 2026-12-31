namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>A basic parser for a BIT STRING object</summary>
public partial interface IAsn1BitStringParser : IAsn1Convertible, IInMemoryRepresentable {
	/// <summary>
	/// Return an InputStream representing the contents of the BIT STRING. The final
	/// byte, if any, may include pad bits. See <see cref="Asn1BitStringParser.PadBits"/>.
	/// </summary>
	/// <returns>an InputStream with its source as the BIT STRING content.</returns>
	System.IO.Stream GetBitStream();

	/// <summary>
	/// Return an InputStream representing the contents of the BIT STRING, where the
	/// content is expected to be octet-aligned (this will be automatically checked
	/// during parsing).
	/// </summary>
	/// <returns>an InputStream with its source as the BIT STRING content.</returns>
	System.IO.Stream GetOctetStream();

	/// <summary>
	/// Return the number of pad bits, if any, in the final byte, if any, read from
	/// <see cref="IAsn1BitStringParser.GetBitStream"/>. This number is in the range zero to seven. That
	/// number of the least significant bits of the final byte, if any, are not part
	/// of the contents and should be ignored. NOTE: Must be called AFTER the stream
	/// has been fully processed. (Does not need to be called if
	/// <see cref="IAsn1BitStringParser.GetOctetStream"/> was used instead of <see cref="IAsn1BitStringParser.GetBitStream"/>).
	/// </summary>
	/// <returns>the number of pad bits. In the range zero to seven.</returns>
	int PadBits { get; }
}
