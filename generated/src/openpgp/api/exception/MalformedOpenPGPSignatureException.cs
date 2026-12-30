namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpSignature;

/*
 * An OpenPGP Signature is malformed (missing required subpackets, etc.).
 */
public partial class MalformedOpenPgpSignatureException : OpenPgpSignatureException {
	public MalformedOpenPgpSignatureException(OpenPgpSignature signature, string message) : base(signature, message) {
	}
}
