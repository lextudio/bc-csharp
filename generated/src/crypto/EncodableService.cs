namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Encodable services allow you to download an encoded copy of their internal state. This is useful for the situation where
///  you need to generate a signature on an external device and it allows for "sign with last round", so a copy of the
///  internal state of the digest, plus the last few blocks of the message are all that needs to be sent, rather than the
///  entire message.
/// </summary>
public partial interface IEncodableService {
	/// <summary>Return an encoded byte array for the services's internal state</summary>
	/// <value>an encoding of the services internal state.</value>
	byte[] EncodedState { get; }
}

public sealed class IEncodableServiceLambda(System.Func<byte[]> body) : IEncodableService {
	public byte[] EncodedState {
		get {
			return body();
		}
	}
}
