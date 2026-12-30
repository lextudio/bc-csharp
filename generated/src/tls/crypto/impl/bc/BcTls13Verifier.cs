namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using SignerOutputStream = Org.BouncyCastle.Crypto.Io.SignerOutputStream;
using Tls13Verifier = Org.BouncyCastle.Tls.Crypto.Tls13Verifier;

internal sealed partial class BcTls13Verifier : Tls13Verifier {
	private readonly SignerOutputStream m_output;

	internal BcTls13Verifier(ISigner verifier) {
		if (verifier == null) {
			throw new System.ArgumentNullException(null, "'verifier' cannot be null");
		}
		this.m_output = new SignerOutputStream(verifier);
	}

	public OutputStream GetOutputStream() {
		return m_output;
	}

	public bool VerifySignature(byte[] signature) {
		return m_output.GetSigner().VerifySignature(signature);
	}
}
