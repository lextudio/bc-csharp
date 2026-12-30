namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Sharpen;

/*
 * generic exception class for PGP encoding/decoding problems
 */
public partial class PgpException : System.Exception, Sharpen.HasCause {
	internal System.Exception underlying;

	public PgpException(string message) : base(message) {
	}

	public PgpException(string message, System.Exception underlying) : base(message, underlying) {
		this.underlying = underlying;
	}

	public virtual System.Exception GetUnderlyingException() {
		return underlying;
	}

	public virtual System.Exception GetCause() {
		return underlying;
	}
}
