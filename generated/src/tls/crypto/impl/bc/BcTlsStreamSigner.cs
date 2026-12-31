namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using SignerOutputStream = Org.BouncyCastle.Crypto.Io.SignerOutputStream;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using ITlsStreamSigner = Org.BouncyCastle.Tls.Crypto.ITlsStreamSigner;

internal partial class BcTlsStreamSigner : ITlsStreamSigner {
	private readonly SignerOutputStream m_output;

	internal BcTlsStreamSigner(ISigner signer) {
		this.m_output = new SignerOutputStream(signer);
	}

	public virtual OutputStream OutputStream {
		get {
			return m_output;
		}
	}

	public virtual byte[] Signature {
		get {
			try {
				return m_output.GetSigner().GenerateSignature();
			}
			catch (CryptoException e) {
				throw new TlsFatalAlert(AlertDescription.internal_error, e);
			}
		}
	}
}
