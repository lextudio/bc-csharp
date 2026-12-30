namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpSignature;

/*
 * An OpenPGP signature is not correct.
 */
public partial class IncorrectOpenPgpSignatureException : OpenPgpSignatureException {
	public IncorrectOpenPgpSignatureException(OpenPgpSignature signature, string message) : base(signature, message) {
	}
}
