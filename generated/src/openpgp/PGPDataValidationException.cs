namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Thrown if the iv at the start of a data stream indicates the wrong key
/// is being used.
/// </summary>
public partial class PgpDataValidationException : PgpException {
	public PgpDataValidationException(string message) : base(message) {
	}
}
