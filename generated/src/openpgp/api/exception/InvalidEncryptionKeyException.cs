namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpCertificate = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpCertificate;

/*
 * Exception that gets thrown if the user tries to encrypt a message for an
 * {@link org.bouncycastle.openpgp.api.OpenPGPCertificate} that does not contain any usable, valid encryption keys.
 */
public partial class InvalidEncryptionKeyException : OpenPgpKeyException {
	public InvalidEncryptionKeyException(OpenPgpCertificate certificate) : base(certificate, "Certificate " + certificate.GetKeyIdentifier() + " does not contain any usable subkeys capable of encryption.") {
	}

	public InvalidEncryptionKeyException(OpenPgpCertificate.OpenPgpComponentKey encryptionSubkey) : base(encryptionSubkey, ComponentKeyErrorMessage(encryptionSubkey)) {
	}

	private static string ComponentKeyErrorMessage(OpenPgpCertificate.OpenPgpComponentKey componentKey) {
		if (componentKey.GetKeyIdentifier().Equals(componentKey.GetCertificate().GetKeyIdentifier())) {
			return "The primary key " + componentKey.GetKeyIdentifier() + " is not usable for encryption.";
		}
		else {
			return "The subkey " + componentKey.GetKeyIdentifier() + " from the certificate " + componentKey.GetCertificate().GetKeyIdentifier() + " is not usable for encryption.";
		}
	}
}
