namespace Org.BouncyCastle.Utilities.IO.Pem;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface for parsers to convert PEM objects into specific objects.
 */
public partial interface PemObjectParser {
	/*
	 * Parse an object out of the PEM object passed in.
	 *
	 * @param obj the PEM object containing the details for the specific object.
	 * @return a specific object represented by the  PEM object.
	 * @throws IOException on a parsing error.
	 */
	object ParseObject(PemObject obj);
}

public sealed class PemObjectParserLambda(System.Func<PemObject, object> body) : PemObjectParser {
	public object ParseObject(PemObject a0) {
		return body(a0);
	}
}
