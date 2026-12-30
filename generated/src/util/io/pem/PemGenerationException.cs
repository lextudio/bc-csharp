namespace Org.BouncyCastle.Utilities.IO.Pem;

using Sharpen;

/*
 * Exception thrown on failure to generate a PEM object.
 */
public partial class PemGenerationException : System.IO.IOException, Sharpen.HasCause {
	private System.Exception cause;

	public PemGenerationException(string message, System.Exception cause) : base(message, cause) {
		this.cause = cause;
	}

	public PemGenerationException(string message) : base(message) {
	}

	public virtual System.Exception GetCause() {
		return cause;
	}
}
