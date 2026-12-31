namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using ITlsBlockCipherImpl = Org.BouncyCastle.Tls.Crypto.Impl.ITlsBlockCipherImpl;

internal sealed partial class BcTlsBlockCipherImpl : ITlsBlockCipherImpl {
	private readonly bool m_isEncrypting;

	private readonly IBlockCipher m_cipher;

	private KeyParameter key;

	internal BcTlsBlockCipherImpl(IBlockCipher cipher, bool isEncrypting) {
		this.m_cipher = cipher;
		this.m_isEncrypting = isEncrypting;
	}

	public void SetKey(byte[] key, int keyOff, int keyLen) {
		this.key = new KeyParameter(key, keyOff, keyLen);
	}

	public void Init(byte[] iv, int ivOff, int ivLen) {
		m_cipher.Init(m_isEncrypting, new ParametersWithIV(key, iv, ivOff, ivLen));
	}

	public int DoFinal(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
		int blockSize = m_cipher.GetBlockSize();
		for (int i = 0; i < inputLength; i += blockSize) {
			m_cipher.ProcessBlock(input, inputOffset + i, output, outputOffset + i);
		}
		return inputLength;
	}

	public int BlockSize {
		get {
			return m_cipher.GetBlockSize();
		}
	}
}
