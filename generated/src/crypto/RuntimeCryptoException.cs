namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * the foundation class for the exceptions thrown by the crypto packages.
 */
public partial class RuntimeCryptoException : CryptoException {
	/*
	 * base constructor.
	 */
	public RuntimeCryptoException() {
	}

	/*
	 * create a RuntimeCryptoException with the given message.
	 *
	 * @param message the message to be carried with the exception.
	 */
	public RuntimeCryptoException(string message) : base(message) {
	}
}
