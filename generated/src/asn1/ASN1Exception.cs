namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Exception thrown in cases of corrupted or unexpected data in a stream.
 */
public partial class Asn1Exception : System.IO.IOException, Org.BouncyCastle.Sharpen.HasCause {
	private System.Exception cause;

	/*
	 * Base constructor
	 *
	 * @param message a message concerning the exception.
	 */
	internal Asn1Exception(string message) : base(message) {
	}

	/*
	 * Constructor when this exception is due to another one.
	 *
	 * @param message a message concerning the exception.
	 * @param cause the exception that caused this exception to be thrown.
	 */
	internal Asn1Exception(string message, System.Exception cause) : base(message, cause) {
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
