namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpSignature;

/// <summary>The OpenPGP certificate (public key) required to verify a signature is not available.</summary>
public partial class MissingIssuerCertException : OpenPgpSignatureException {
	public MissingIssuerCertException(OpenPgpSignature signature, string message) : base(signature, message) {
	}
}
