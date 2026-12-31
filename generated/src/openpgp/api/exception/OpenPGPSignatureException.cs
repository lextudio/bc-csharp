namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception;

using Org.BouncyCastle.Sharpen;
using OpenPgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpSignature;
using PgpSignatureException = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureException;

public partial class OpenPgpSignatureException : PgpSignatureException {
	private readonly OpenPgpSignature signature;

	public OpenPgpSignatureException(OpenPgpSignature signature, string message) : base(message) {
		this.signature = signature;
	}

	public virtual OpenPgpSignature Signature {
		get {
			return signature;
		}
	}
}
