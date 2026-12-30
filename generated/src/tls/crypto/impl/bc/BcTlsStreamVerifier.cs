namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using SignerOutputStream = Org.BouncyCastle.Crypto.Io.SignerOutputStream;
using TlsStreamVerifier = Org.BouncyCastle.Tls.Crypto.TlsStreamVerifier;

internal partial class BcTlsStreamVerifier : TlsStreamVerifier {
	private readonly SignerOutputStream m_output;

	private readonly byte[] m_signature;

	internal BcTlsStreamVerifier(ISigner verifier, byte[] signature) {
		this.m_output = new SignerOutputStream(verifier);
		this.m_signature = signature;
	}

	public virtual OutputStream GetOutputStream() {
		return m_output;
	}

	public virtual bool IsVerified() {
		return m_output.GetSigner().VerifySignature(m_signature);
	}
}
