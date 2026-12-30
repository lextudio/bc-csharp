namespace Org.BouncyCastle.Crypto;

using Sharpen;

/*
 * Exception thrown by a stateful signature algorithm when the private key counter is exhausted.
 */
public partial class ExhaustedPrivateKeyException : System.InvalidOperationException {
	public ExhaustedPrivateKeyException(string msg) : base(msg) {
	}
}
