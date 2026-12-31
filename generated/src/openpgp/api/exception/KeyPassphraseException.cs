namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpCertificate = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpCertificate;

public partial class KeyPassphraseException : OpenPgpKeyException, Org.BouncyCastle.Sharpen.HasCause {
	private readonly System.Exception cause;

	public KeyPassphraseException(OpenPgpCertificate.OpenPgpComponentKey key, string message, System.Exception cause) : base(key, message + "\n" + ComponentKeyErrorMessage(key, cause)) {
		this.cause = cause;
	}

	public KeyPassphraseException(OpenPgpCertificate.OpenPgpComponentKey key, System.Exception cause) : base(key, ComponentKeyErrorMessage(key, cause)) {
		this.cause = cause;
	}

	private static string ComponentKeyErrorMessage(OpenPgpCertificate.OpenPgpComponentKey key, System.Exception cause) {
		if (key.KeyIdentifier.Equals(key.Certificate.KeyIdentifier)) {
			return "Cannot unlock primary key " + key.KeyIdentifier + ": " + cause.Message;
		}
		else {
			return "Cannot unlock subkey " + key.KeyIdentifier + " from key " + key.Certificate.KeyIdentifier + ": " + cause.Message;
		}
	}

	public override System.Exception GetCause() {
		return cause;
	}
}
