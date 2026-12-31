namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Parser DER EXTERNAL tagged objects.</summary>
public partial class DerExternalParser : IAsn1ExternalParser {
	private Asn1StreamParser _parser;

	/// <summary>Base constructor.</summary>
	/// <param name="parser">the underlying parser to read the DER EXTERNAL from.</param>
	public DerExternalParser(Asn1StreamParser parser) {
		this._parser = parser;
	}

	public virtual IAsn1Convertible ReadObject() {
		return _parser.ReadObject();
	}

	/// <summary>Return an in-memory, encodable, representation of the EXTERNAL object.</summary>
	/// <returns>a DERExternal.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the data.</remarks>
	public virtual Asn1Object GetLoadedObject() {
		return Parse(_parser);
	}

	/// <summary>Return an DERExternal representing this parser and its contents.</summary>
	/// <returns>an DERExternal</returns>
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException ioe) {
			throw new Asn1ParsingException("unable to get DER object", ioe);
		}
		catch (System.ArgumentException ioe) {
			throw new Asn1ParsingException("unable to get DER object", ioe);
		}
	}

	internal static DLExternal Parse(Asn1StreamParser sp) {
		Asn1Sequence seq = new DLSequence(sp.ReadVector());
		try {
			return DLExternal.FromSequence(seq);
		}
		catch (System.ArgumentException e) {
			throw new Asn1Exception("corrupted stream detected", e);
		}
		catch (System.InvalidOperationException e) {
			throw new Asn1Exception("corrupted stream detected", e);
		}
	}
}
