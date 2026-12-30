namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * the foundation class for the hard exceptions thrown by the crypto packages.
 */
public partial class CryptoException : System.Exception, Org.BouncyCastle.Sharpen.HasCause {
	private System.Exception cause;

	/*
	 * base constructor.
	 */
	public CryptoException() {
	}

	/*
	 * create a CryptoException with the given message.
	 *
	 * @param message the message to be carried with the exception.
	 */
	public CryptoException(string message) : base(message) {
	}

	/*
	 * Create a CryptoException with the given message and underlying cause.
	 *
	 * @param message message describing exception.
	 * @param cause the throwable that was the underlying cause.
	 */
	public CryptoException(string message, System.Exception cause) : base(message, cause) {
		this.cause = cause;
	}

	public virtual System.Exception GetCause() {
		return cause;
	}
}
