namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/*
 * Thrown if the iv at the start of a data stream indicates the wrong key
 * is being used.
 */
public partial class PgpDataValidationException : PgpException {
	/*
	 * @param message
	 */
	public PgpDataValidationException(string message) : base(message) {
	}
}
