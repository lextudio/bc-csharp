namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpSignature;

/// <summary>An OpenPGP signature is not correct.</summary>
public partial class IncorrectOpenPgpSignatureException : OpenPgpSignatureException {
	public IncorrectOpenPgpSignatureException(OpenPgpSignature signature, string message) : base(signature, message) {
	}
}
