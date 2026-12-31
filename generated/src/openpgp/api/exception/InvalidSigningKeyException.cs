namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpCertificate = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpCertificate;
using OpenPgpKey = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpKey;

public partial class InvalidSigningKeyException : OpenPgpKeyException {
	public InvalidSigningKeyException(OpenPgpKey key) : base(key, "The key " + key.KeyIdentifier + " does not contain any usable component keys capable of signing.") {
	}

	public InvalidSigningKeyException(OpenPgpCertificate.OpenPgpComponentKey componentKey) : base(componentKey, ComponentKeyErrorMessage(componentKey)) {
	}

	private static string ComponentKeyErrorMessage(OpenPgpCertificate.OpenPgpComponentKey componentKey) {
		if (componentKey.KeyIdentifier.Equals(componentKey.Certificate.KeyIdentifier)) {
			return "The primary key " + componentKey.KeyIdentifier + " is not usable for signing.";
		}
		else {
			return "The subkey " + componentKey.KeyIdentifier + " from the certificate " + componentKey.Certificate.KeyIdentifier + " is not usable for signing.";
		}
	}
}
