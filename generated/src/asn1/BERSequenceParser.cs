namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/// <summary>Parser for indefinite-length SEQUENCEs.</summary>
public partial class BerSequenceParser : IAsn1SequenceParser {
	private Asn1StreamParser _parser;

	internal BerSequenceParser(Asn1StreamParser parser) {
		this._parser = parser;
	}

	/// <summary>Read the next object in the SEQUENCE.</summary>
	/// <returns>the next object in the SEQUENCE, null if there are no more.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue reading the underlying stream.</remarks>
	public virtual IAsn1Convertible ReadObject() {
		return _parser.ReadObject();
	}

	/// <summary>Return an in-memory, encodable, representation of the SEQUENCE.</summary>
	/// <returns>a BERSequence.</returns>
	/// <remarks>Throws <c>IOException</c> if there is an issue loading the data.</remarks>
	public virtual Asn1Object GetLoadedObject() {
		return Parse(_parser);
	}

	/// <summary>Return an BERSequence representing this parser and its contents.</summary>
	/// <returns>an BERSequence</returns>
	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException(e.Message, e);
		}
	}

	internal static BerSequence Parse(Asn1StreamParser sp) {
		return new BerSequence(sp.ReadVector());
	}
}
