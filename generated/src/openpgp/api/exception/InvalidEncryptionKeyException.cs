namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpCertificate = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpCertificate;

/// <summary>
/// Exception that gets thrown if the user tries to encrypt a message for an
/// <see cref="OpenPgpCertificate"/> that does not contain any usable, valid encryption keys.
/// </summary>
public partial class InvalidEncryptionKeyException : OpenPgpKeyException {
	public InvalidEncryptionKeyException(OpenPgpCertificate certificate) : base(certificate, "Certificate " + certificate.KeyIdentifier + " does not contain any usable subkeys capable of encryption.") {
	}

	public InvalidEncryptionKeyException(OpenPgpCertificate.OpenPgpComponentKey encryptionSubkey) : base(encryptionSubkey, ComponentKeyErrorMessage(encryptionSubkey)) {
	}

	private static string ComponentKeyErrorMessage(OpenPgpCertificate.OpenPgpComponentKey componentKey) {
		if (componentKey.KeyIdentifier.Equals(componentKey.Certificate.KeyIdentifier)) {
			return "The primary key " + componentKey.KeyIdentifier + " is not usable for encryption.";
		}
		else {
			return "The subkey " + componentKey.KeyIdentifier + " from the certificate " + componentKey.Certificate.KeyIdentifier + " is not usable for encryption.";
		}
	}
}
