namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>generic exception class for PGP encoding/decoding problems</summary>
public partial class PgpException : System.Exception, Org.BouncyCastle.Sharpen.HasCause {
	internal System.Exception underlying;

	public PgpException(string message) : base(message) {
	}

	public PgpException(string message, System.Exception underlying) : base(message, underlying) {
		this.underlying = underlying;
	}

	public virtual System.Exception UnderlyingException {
		get {
			return underlying;
		}
	}

	public virtual System.Exception GetCause() {
		return underlying;
	}
}
