namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using ChaCha7539Engine = Org.BouncyCastle.Crypto.Engines.ChaCha7539Engine;
using ITlsRecordNumberMask = Org.BouncyCastle.Tls.Crypto.Impl.ITlsRecordNumberMask;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;

/// <summary>
/// RFC 9147 4.2.3: Mask = ChaCha20(sn_key, Ciphertext[0..3], Ciphertext[4..15]), i.e. the ChaCha20 block
/// selected by the 32-bit little-endian counter in the first 4 ciphertext bytes and the 96-bit nonce in the
/// following 12 bytes.
/// </summary>
public partial class BcTlsChaCha20RecordNumberMask : ITlsRecordNumberMask {
	private static readonly byte[] ZEROES = new byte[16];

	private readonly ChaCha7539Engine cipher = new ChaCha7539Engine();

	private KeyParameter key;

	public virtual void SetKey(byte[] key, int keyOff, int keyLen) {
		this.key = new KeyParameter(key, keyOff, keyLen);
	}

	public virtual void GenerateMask(byte[] ciphertext, int ciphertextOff, byte[] mask, int maskOff) {
		if (null == key) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		try {
			long counter = Pack.LittleEndianToInt(ciphertext, ciphertextOff) & 0xFFFFFFFFL;
			byte[] nonce = new byte[12];
			JavaSystem.Arraycopy(ciphertext, ciphertextOff + 4, nonce, 0, 12);
			cipher.Init(true, new ParametersWithIV(key, nonce));
			cipher.Skip(counter * 64L);
			cipher.ProcessBytes(ZEROES, 0, 16, mask, maskOff);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}
}
