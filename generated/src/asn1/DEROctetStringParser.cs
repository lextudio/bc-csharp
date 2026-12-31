namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Parser for DER encoded OCTET STRINGS</summary>
public partial class DerOctetStringParser : IAsn1OctetStringParser {
	private DefiniteLengthInputStream stream;

	internal DerOctetStringParser(DefiniteLengthInputStream stream) {
		this.stream = stream;
	}

	/// <summary>Return an InputStream representing the contents of the OCTET STRING.</summary>
	/// <value>an InputStream with its source as the OCTET STRING content.</value>
	public virtual System.IO.Stream OctetStream {
		get {
			return stream;
		}
	}

	/// <summary>Return an in-memory, encodable, representation of the OCTET STRING.</summary>
	/// <returns>a DEROctetString.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the data.</remarks>
	public virtual Asn1Object GetLoadedObject() {
		return new DerOctetString(stream.ToByteArray());
	}

	/// <summary>Return an DEROctetString representing this parser and its contents.</summary>
	/// <returns>an DEROctetString</returns>
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException("IOException converting stream to byte array: " + e.Message, e);
		}
	}
}
