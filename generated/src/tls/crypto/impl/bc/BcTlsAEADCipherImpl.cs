namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IAeadBlockCipher = Org.BouncyCastle.Crypto.Modes.IAeadBlockCipher;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ITlsAeadCipherImpl = Org.BouncyCastle.Tls.Crypto.Impl.ITlsAeadCipherImpl;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;

internal sealed partial class BcTlsAeadCipherImpl : ITlsAeadCipherImpl {
	private readonly bool m_isEncrypting;

	private readonly IAeadBlockCipher m_cipher;

	private KeyParameter key;

	internal BcTlsAeadCipherImpl(IAeadBlockCipher cipher, bool isEncrypting) {
		this.m_cipher = cipher;
		this.m_isEncrypting = isEncrypting;
	}

	public void SetKey(byte[] key, int keyOff, int keyLen) {
		this.key = new KeyParameter(key, keyOff, keyLen);
	}

	public void Init(byte[] nonce, int macSize) {
		m_cipher.Init(m_isEncrypting, new AeadParameters(key, macSize * 8, nonce, null));
	}

	public int GetOutputSize(int inputLength) {
		return m_cipher.GetOutputSize(inputLength);
	}

	public int DoFinal(byte[] additionalData, byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
		if (!Arrays.IsNullOrEmpty(additionalData)) {
			m_cipher.ProcessAadBytes(additionalData, 0, additionalData.Length);
		}
		int len = m_cipher.ProcessBytes(input, inputOffset, inputLength, output, outputOffset);
		try {
			len += m_cipher.DoFinal(output, outputOffset + len);
		}
		catch (InvalidCipherTextException e) {
			throw new TlsFatalAlert(AlertDescription.bad_record_mac, e);
		}
		return len;
	}
}
