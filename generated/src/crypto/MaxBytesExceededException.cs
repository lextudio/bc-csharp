namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * this exception is thrown whenever a cipher requires a change of key, iv
 * or similar after x amount of bytes enciphered
 */
public partial class MaxBytesExceededException : RuntimeCryptoException {
	/*
	 * base constructor.
	 */
	public MaxBytesExceededException() {
	}

	/*
	 * create an with the given message.
	 *
	 * @param message the message to be carried with the exception.
	 */
	public MaxBytesExceededException(string message) : base(message) {
	}
}
