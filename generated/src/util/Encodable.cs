namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/*
 * Interface implemented by objects that can be converted into byte arrays.
 */
public partial interface IEncodable {
	/*
	 * Return a byte array representing the implementing object.
	 *
	 * @return a byte array representing the encoding.
	 * @throws java.io.IOException if an issue arises generation the encoding.
	 */
	byte[] GetEncoded();
}

public sealed class IEncodableLambda(System.Func<byte[]> body) : IEncodable {
	public byte[] GetEncoded() {
		return body();
	}
}
