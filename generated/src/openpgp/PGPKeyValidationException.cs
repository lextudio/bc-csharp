namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/*
 * Thrown if the key checksum is invalid.
 */
public partial class PgpKeyValidationException : PgpException {
	/*
	 * @param message
	 */
	public PgpKeyValidationException(string message) : base(message) {
	}
}
