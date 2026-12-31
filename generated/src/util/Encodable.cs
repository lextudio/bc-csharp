namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/// <summary>Interface implemented by objects that can be converted into byte arrays.</summary>
public partial interface IEncodable {
	/// <summary>Return a byte array representing the implementing object.</summary>
	/// <returns>a byte array representing the encoding.</returns>
	/// <remarks>Throws <c>java.io.IOException</c> if an issue arises generation the encoding.</remarks>
	byte[] GetEncoded();
}

public sealed class IEncodableLambda(System.Func<byte[]> body) : IEncodable {
	public byte[] GetEncoded() {
		return body();
	}
}
