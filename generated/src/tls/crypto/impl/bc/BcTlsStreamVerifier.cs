namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using SignerOutputStream = Org.BouncyCastle.Crypto.Io.SignerOutputStream;
using ITlsStreamVerifier = Org.BouncyCastle.Tls.Crypto.ITlsStreamVerifier;

internal partial class BcTlsStreamVerifier : ITlsStreamVerifier {
	private readonly SignerOutputStream m_output;

	private readonly byte[] m_signature;

	internal BcTlsStreamVerifier(ISigner verifier, byte[] signature) {
		this.m_output = new SignerOutputStream(verifier);
		this.m_signature = signature;
	}

	public virtual OutputStream OutputStream {
		get {
			return m_output;
		}
	}

	public virtual bool IsVerified {
		get {
			return m_output.GetSigner().VerifySignature(m_signature);
		}
	}
}
