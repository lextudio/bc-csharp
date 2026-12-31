namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/// <summary>Parser class for DL SEQUENCEs.</summary>
public partial class DLSequenceParser : IAsn1SequenceParser {
	private Asn1StreamParser _parser;

	internal DLSequenceParser(Asn1StreamParser parser) {
		this._parser = parser;
	}

	/// <summary>Return the next object in the SEQUENCE.</summary>
	/// <returns>next object in SEQUENCE.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the object.</remarks>
	public virtual IAsn1Convertible ReadObject() {
		return _parser.ReadObject();
	}

	/// <summary>Return an in memory, encodable, representation of the SEQUENCE.</summary>
	/// <returns>a DLSequence.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the data.</remarks>
	public virtual Asn1Object GetLoadedObject() {
		return DLFactory.CreateSequence(_parser.ReadVector());
	}

	/// <summary>Return a DLSequence representing this parser and its contents.</summary>
	/// <returns>a DLSequence.</returns>
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException(e.Message, e);
		}
	}
}
