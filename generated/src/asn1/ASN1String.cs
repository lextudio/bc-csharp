namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * General interface implemented by ASN.1 STRING objects for extracting the content String.
 */
public partial interface IAsn1String {
	/*
	 * Return a Java String representation of this STRING type's content.
	 * @return a Java String representation of this STRING.
	 */
	string GetString();
}

public sealed class IAsn1StringLambda(System.Func<string> body) : IAsn1String {
	public string GetString() {
		return body();
	}
}
