namespace Org.BouncyCastle.Utilities.IO.Pem;

using Org.BouncyCastle.Sharpen;

/// <summary>Exception thrown on failure to generate a PEM object.</summary>
public partial class PemGenerationException : System.IO.IOException, Org.BouncyCastle.Sharpen.HasCause {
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
