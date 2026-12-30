namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Sharpen;

public partial class PgpSignatureException : PgpException {
	public PgpSignatureException(string message) : base(message) {
	}

	public PgpSignatureException(string message, System.Exception cause) : base(message, cause) {
	}
}
