namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>General interface implemented by ASN.1 STRING objects for extracting the content String.</summary>
public partial interface IAsn1String {
	/// <summary>Return a Java String representation of this STRING type's content.</summary>
	/// <value>a Java String representation of this STRING.</value>
	string String { get; }
}

public sealed class IAsn1StringLambda(System.Func<string> body) : IAsn1String {
	public string String {
		get {
			return body();
		}
	}
}
