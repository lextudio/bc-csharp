namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Base exception for various TLS alerts.</summary>
public partial class TlsException : System.IO.IOException, Org.BouncyCastle.Sharpen.HasCause {
	// TODO Some day we might be able to just pass this down to IOException (1.6+)
	protected System.Exception cause;

	public TlsException(string message) : this(message, null) {
	}

	public TlsException(string message, System.Exception cause) : base(message, cause) {
		this.cause = cause;
	}

	public virtual System.Exception GetCause() {
		return cause;
	}
}
