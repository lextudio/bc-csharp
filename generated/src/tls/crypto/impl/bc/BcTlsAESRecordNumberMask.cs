namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ITlsRecordNumberMask = Org.BouncyCastle.Tls.Crypto.Impl.ITlsRecordNumberMask;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;

/// <summary>RFC 9147 4.2.3: Mask = AES-ECB(sn_key, Ciphertext[0..15]).</summary>
public partial class BcTlsAesRecordNumberMask : ITlsRecordNumberMask {
	private readonly IBlockCipher cipher;

	public BcTlsAesRecordNumberMask(IBlockCipher cipher) {
		this.cipher = cipher;
	}

	public virtual void SetKey(byte[] key, int keyOff, int keyLen) {
		try {
			cipher.Init(true, new KeyParameter(key, keyOff, keyLen));
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}

	public virtual void GenerateMask(byte[] ciphertext, int ciphertextOff, byte[] mask, int maskOff) {
		try {
			cipher.ProcessBlock(ciphertext, ciphertextOff, mask, maskOff);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}
}
