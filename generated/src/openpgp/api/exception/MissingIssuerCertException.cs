namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Sharpen;
using OpenPgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpSignature;

/*
 * The OpenPGP certificate (public key) required to verify a signature is not available.
 */
public partial class MissingIssuerCertException : OpenPgpSignatureException {
	public MissingIssuerCertException(OpenPgpSignature signature, string message) : base(signature, message) {
	}
}
