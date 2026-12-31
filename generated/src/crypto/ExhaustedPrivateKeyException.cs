namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Exception thrown by a stateful signature algorithm when the private key counter is exhausted.
/// </summary>
public partial class ExhaustedPrivateKeyException : System.InvalidOperationException {
	public ExhaustedPrivateKeyException(string msg) : base(msg) {
	}
}
