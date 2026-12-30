namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial class PgpRuntimeOperationException : Org.BouncyCastle.Sharpen.RuntimeException, Org.BouncyCastle.Sharpen.HasCause {
	private readonly System.Exception cause;

	public PgpRuntimeOperationException(string message, System.Exception cause) : base(message, cause) {
		this.cause = cause;
	}

	public virtual System.Exception GetCause() {
		return cause;
	}
}
