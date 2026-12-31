namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/// <summary>Exception thrown if an attempt is made to encode invalid data, or some other failure occurs.</summary>
public partial class EncoderException : System.InvalidOperationException, Org.BouncyCastle.Sharpen.HasCause {
	private System.Exception cause;

	internal EncoderException(string msg, System.Exception cause) : base(msg, cause) {
		this.cause = cause;
	}

	public virtual System.Exception GetCause() {
		return cause;
	}
}
