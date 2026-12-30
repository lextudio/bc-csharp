namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial class PgpSignatureException : PgpException {
	public PgpSignatureException(string message) : base(message) {
	}

	public PgpSignatureException(string message, System.Exception cause) : base(message, cause) {
	}
}
