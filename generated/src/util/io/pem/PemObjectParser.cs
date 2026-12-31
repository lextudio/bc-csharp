namespace Org.BouncyCastle.Utilities.IO.Pem;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for parsers to convert PEM objects into specific objects.</summary>
public partial interface IPemObjectParser {
	/// <summary>Parse an object out of the PEM object passed in.</summary>
	/// <param name="obj">the PEM object containing the details for the specific object.</param>
	/// <returns>a specific object represented by the  PEM object.</returns>
	/// <remarks>Throws <c>IOException</c> on a parsing error.</remarks>
	object ParseObject(PemObject obj);
}

public sealed class PemObjectParserLambda(System.Func<PemObject, object> body) : IPemObjectParser {
	public object ParseObject(PemObject a0) {
		return body(a0);
	}
}
