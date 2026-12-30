namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/*
 * Exception thrown if an attempt is made to decode invalid data, or some other failure occurs.
 */
public partial class DecoderException : System.FormatException, Org.BouncyCastle.Sharpen.HasCause {
	private System.Exception cause;

	internal DecoderException(string msg, System.Exception cause) : base(msg, cause) {
		this.cause = cause;
	}

	public virtual System.Exception GetCause() {
		return cause;
	}
}
