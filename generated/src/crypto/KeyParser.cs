namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IKeyParser {
	AsymmetricKeyParameter ReadKey(InputStream stream);
}

public sealed class IKeyParserLambda(System.Func<InputStream, AsymmetricKeyParameter> body) : IKeyParser {
	public AsymmetricKeyParameter ReadKey(InputStream a0) {
		return body(a0);
	}
}
