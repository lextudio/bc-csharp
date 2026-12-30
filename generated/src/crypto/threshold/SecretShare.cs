namespace Org.BouncyCastle.Crypto.Threshold;

using Org.BouncyCastle.Sharpen;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;

public partial interface ISecretShare : IEncodable {
}

public sealed class ISecretShareLambda(System.Func<byte[]> body) : ISecretShare {
	public byte[] GetEncoded() {
		return body();
	}
}
