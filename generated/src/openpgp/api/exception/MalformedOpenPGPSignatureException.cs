namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpSignature;

/// <summary>An OpenPGP Signature is malformed (missing required subpackets, etc.).</summary>
public partial class MalformedOpenPgpSignatureException : OpenPgpSignatureException {
	public MalformedOpenPgpSignatureException(OpenPgpSignature signature, string message) : base(signature, message) {
	}
}
