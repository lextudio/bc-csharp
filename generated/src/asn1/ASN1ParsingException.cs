namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Exception thrown when correctly encoded, but unexpected data is found in a stream while building an object.
 */
public partial class Asn1ParsingException : System.InvalidOperationException, Org.BouncyCastle.Sharpen.HasCause {
	private System.Exception cause;

	/*
	 * Base constructor
	 *
	 * @param message a message concerning the exception.
	 */
	public Asn1ParsingException(string message) : base(message) {
	}

	/*
	 * Constructor when this exception is due to another one.
	 *
	 * @param message a message concerning the exception.
	 * @param cause the exception that caused this exception to be thrown.
	 */
	public Asn1ParsingException(string message, System.Exception cause) : base(message, cause) {
		this.cause = cause;
	}

	/*
	 * Return the underlying cause of this exception, if any.
	 *
	 * @return the exception causing this one, null if there isn't one.
	 */
	public virtual System.Exception GetCause() {
		return cause;
	}
}
