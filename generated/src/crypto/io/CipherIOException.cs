namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;

/*
 * {@link IOException} wrapper around an exception indicating a problem with the use of a cipher.
 */
public partial class CipherIOException : System.IO.IOException, Org.BouncyCastle.Sharpen.HasCause {
	private readonly System.Exception cause;

	public CipherIOException(string message, System.Exception cause) : base(message, cause) {
		this.cause = cause;
	}

	public virtual System.Exception GetCause() {
		return cause;
	}
}
