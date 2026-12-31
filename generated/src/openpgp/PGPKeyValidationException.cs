namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>Thrown if the key checksum is invalid.</summary>
public partial class PgpKeyValidationException : PgpException {
	public PgpKeyValidationException(string message) : base(message) {
	}
}
