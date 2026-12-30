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
		if (key.GetKeyIdentifier().Equals(key.GetCertificate().GetKeyIdentifier())) {
			return "Cannot unlock primary key " + key.GetKeyIdentifier() + ": " + cause.Message;
		}
		else {
			return "Cannot unlock subkey " + key.GetKeyIdentifier() + " from key " + key.GetCertificate().GetKeyIdentifier() + ": " + cause.Message;
		}
	}

	public override System.Exception GetCause() {
		return cause;
	}
}
