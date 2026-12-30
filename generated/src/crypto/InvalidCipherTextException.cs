namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * this exception is thrown whenever we find something we don't expect in a
 * message.
 */
public partial class InvalidCipherTextException : CryptoException {
	/*
	 * base constructor.
	 */
	public InvalidCipherTextException() {
	}

	/*
	 * create a InvalidCipherTextException with the given message.
	 *
	 * @param message the message to be carried with the exception.
	 */
	public InvalidCipherTextException(string message) : base(message) {
	}

	/*
	 * create a InvalidCipherTextException with the given message.
	 *
	 * @param message the message to be carried with the exception.
	 * @param cause the root cause of the exception.
	 */
	public InvalidCipherTextException(string message, System.Exception cause) : base(message, cause) {
	}
}
