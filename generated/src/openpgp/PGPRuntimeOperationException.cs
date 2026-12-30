namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Sharpen;

public partial class PgpRuntimeOperationException : Sharpen.RuntimeException, Sharpen.HasCause {
	private readonly System.Exception cause;

	public PgpRuntimeOperationException(string message, System.Exception cause) : base(message, cause) {
		this.cause = cause;
	}

	public virtual System.Exception GetCause() {
		return cause;
	}
}
