namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using SignerOutputStream = Org.BouncyCastle.Crypto.Io.SignerOutputStream;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using TlsStreamSigner = Org.BouncyCastle.Tls.Crypto.TlsStreamSigner;

internal partial class BcTlsStreamSigner : TlsStreamSigner {
	private readonly SignerOutputStream m_output;

	internal BcTlsStreamSigner(ISigner signer) {
		this.m_output = new SignerOutputStream(signer);
	}

	public virtual OutputStream GetOutputStream() {
		return m_output;
	}

	public virtual byte[] GetSignature() {
		try {
			return m_output.GetSigner().GenerateSignature();
		}
		catch (CryptoException e) {
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}
}
