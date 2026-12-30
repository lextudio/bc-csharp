namespace Org.BouncyCastle.Utilities.Encoders;

using Sharpen;

/*
 * Exception thrown if an attempt is made to encode invalid data, or some other failure occurs.
 */
public partial class EncoderException : System.InvalidOperationException, Sharpen.HasCause {
	private System.Exception cause;

	internal EncoderException(string msg, System.Exception cause) : base(msg, cause) {
		this.cause = cause;
	}

	public virtual System.Exception GetCause() {
		return cause;
	}
}
