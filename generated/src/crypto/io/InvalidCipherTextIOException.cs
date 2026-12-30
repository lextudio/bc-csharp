namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;

/*
 * {@link IOException} wrapper around an exception indicating an invalid ciphertext, such as in
 * authentication failure during finalisation of an AEAD cipher. For use in streams that need to
 * expose invalid ciphertext errors.
 */
public partial class InvalidCipherTextIOException : CipherIOException {
	public InvalidCipherTextIOException(string message, System.Exception cause) : base(message, cause) {
	}
}
