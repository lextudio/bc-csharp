namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ChaCha7539Engine = Org.BouncyCastle.Crypto.Engines.ChaCha7539Engine;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using Poly1305 = Org.BouncyCastle.Crypto.Macs.Poly1305;
using TlsAeadCipherImpl = Org.BouncyCastle.Tls.Crypto.Impl.TlsAeadCipherImpl;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

public partial class BcChaCha20Poly1305 : TlsAeadCipherImpl {
	private static readonly byte[] ZEROES = new byte[15];

	protected readonly ChaCha7539Engine cipher = new ChaCha7539Engine();

	protected readonly Poly1305 mac = new Poly1305();

	protected readonly bool isEncrypting;

	public BcChaCha20Poly1305(bool isEncrypting) {
		this.isEncrypting = isEncrypting;
	}

	public virtual int DoFinal(byte[] additionalData, byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
		int additionalDataLength = 0;
		if (!Arrays.IsNullOrEmpty(additionalData)) {
			additionalDataLength = additionalData.Length;
			UpdateMAC(additionalData, 0, additionalData.Length);
		}
		if (isEncrypting) {
			int ciphertextLength = inputLength;
			int outputLength = cipher.ProcessBytes(input, inputOffset, inputLength, output, outputOffset);
			if (ciphertextLength != outputLength) {
				throw new System.InvalidOperationException();
			}
			UpdateMAC(output, outputOffset, ciphertextLength);
			byte[] lengths = new byte[16];
			Pack.LongToLittleEndian(additionalDataLength & 0xFFFFFFFFL, lengths, 0);
			Pack.LongToLittleEndian(ciphertextLength & 0xFFFFFFFFL, lengths, 8);
			mac.BlockUpdate(lengths, 0, 16);
			mac.DoFinal(output, outputOffset + ciphertextLength);
			return ciphertextLength + 16;
		}
		else {
			int ciphertextLength = inputLength - 16;
			UpdateMAC(input, inputOffset, ciphertextLength);
			byte[] expectedMac = new byte[16];
			Pack.LongToLittleEndian(additionalDataLength & 0xFFFFFFFFL, expectedMac, 0);
			Pack.LongToLittleEndian(ciphertextLength & 0xFFFFFFFFL, expectedMac, 8);
			mac.BlockUpdate(expectedMac, 0, 16);
			mac.DoFinal(expectedMac, 0);
			bool badMac = !TlsUtilities.ConstantTimeAreEqual(16, expectedMac, 0, input, inputOffset + ciphertextLength);
			if (badMac) {
				throw new TlsFatalAlert(AlertDescription.bad_record_mac);
			}
			int outputLength = cipher.ProcessBytes(input, inputOffset, ciphertextLength, output, outputOffset);
			if (ciphertextLength != outputLength) {
				throw new System.InvalidOperationException();
			}
			return ciphertextLength;
		}
	}

	public virtual int GetOutputSize(int inputLength) {
		return isEncrypting ? inputLength + 16 : inputLength - 16;
	}

	public virtual void Init(byte[] nonce, int macSize) {
		if (nonce == null || nonce.Length != 12 || macSize != 16) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		cipher.Init(isEncrypting, new ParametersWithIV(null, nonce));
		InitMAC();
	}

	public virtual void SetKey(byte[] key, int keyOff, int keyLen) {
		KeyParameter cipherKey = new KeyParameter(key, keyOff, keyLen);
		cipher.Init(isEncrypting, new ParametersWithIV(cipherKey, ZEROES, 0, 12));
	}

	protected virtual void InitMAC() {
		byte[] firstBlock = new byte[64];
		cipher.ProcessBytes(firstBlock, 0, 64, firstBlock, 0);
		mac.Init(new KeyParameter(firstBlock, 0, 32));
		Arrays.Fill(firstBlock, unchecked((byte)(0)));
	}

	protected virtual void UpdateMAC(byte[] buf, int off, int len) {
		mac.BlockUpdate(buf, off, len);
		int partial = len % 16;
		if (partial != 0) {
			mac.BlockUpdate(ZEROES, 0, 16 - partial);
		}
	}
}
