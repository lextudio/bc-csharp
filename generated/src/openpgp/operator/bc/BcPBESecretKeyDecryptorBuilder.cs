namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IPbeSecretKeyDecryptorBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyDecryptorBuilder;
using IPgpDigestCalculatorProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculatorProvider;
using IPgps2kCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgps2kCalculator;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using PbeSecretKeyDecryptor = Org.BouncyCastle.Bcpg.OpenPgp.PbeSecretKeyDecryptor;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;

public partial class BcPbeSecretKeyDecryptorBuilder : IPbeSecretKeyDecryptorBuilder {
	private IPgpDigestCalculatorProvider calculatorProvider;

	public BcPbeSecretKeyDecryptorBuilder(IPgpDigestCalculatorProvider calculatorProvider) {
		this.calculatorProvider = calculatorProvider;
	}

	internal sealed class PbeSecretKeyDecryptor_1 : PbeSecretKeyDecryptor {
		internal PbeSecretKeyDecryptor_1(BcPbeSecretKeyDecryptorBuilder outer_, char[] base0_, IPgpDigestCalculatorProvider base1_, IPgps2kCalculator base2_) : base(base0_, base1_, base2_) {
			this.outer_ = outer_;
		}

		public override byte[] RecoverKeyData(int encAlgorithm, byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen) {
			try {
				return BcUtil.ProcessBufferedBlockCipher(false, BcImplProvider.CreateBlockCipher(encAlgorithm), key, iv, keyData, keyOff, keyLen);
			}
			catch (InvalidCipherTextException e) {
				throw new PgpException("decryption failed: " + e.Message, e);
			}
		}

		public override byte[] RecoverKeyData(int encAlgorithm, int aeadAlgorithm, byte[] s2kKey, byte[] iv, int packetTag, int keyVersion, byte[] keyData, byte[] pubkeyData) {
			return BcAeadUtil.ProcessAeadKeyData(false, encAlgorithm, aeadAlgorithm, s2kKey, iv, packetTag, keyVersion, keyData, 0, keyData.Length, pubkeyData);
		}

		internal readonly BcPbeSecretKeyDecryptorBuilder outer_;
	}

	public virtual PbeSecretKeyDecryptor Build(char[] passPhrase) {
		return new PbeSecretKeyDecryptor_1(this, passPhrase, calculatorProvider, new BcPgps2kCalculator());
	}
}
