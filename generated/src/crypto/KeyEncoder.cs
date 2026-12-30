namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IKeyEncoder {
	byte[] GetEncoded(AsymmetricKeyParameter keyParameter);
}

public sealed class IKeyEncoderLambda(System.Func<AsymmetricKeyParameter, byte[]> body) : IKeyEncoder {
	public byte[] GetEncoded(AsymmetricKeyParameter a0) {
		return body(a0);
	}
}
