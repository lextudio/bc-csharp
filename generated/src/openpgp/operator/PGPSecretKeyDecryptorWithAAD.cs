namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public abstract partial class PgpSecretKeyDecryptorWithAad : PbeSecretKeyDecryptor {
	public PgpSecretKeyDecryptorWithAad(char[] passPhrase, IPgpDigestCalculatorProvider calculatorProvider) : base(passPhrase, calculatorProvider) {
	}

	public PgpSecretKeyDecryptorWithAad(char[] passPhrase, IPgpDigestCalculatorProvider calculatorProvider, IPgps2kCalculator s2kCalculator) : base(passPhrase, calculatorProvider, s2kCalculator) {
	}

	public override byte[] RecoverKeyData(int encAlgorithm, byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen) {
		return RecoverKeyData(encAlgorithm, key, iv, null, keyData, keyOff, keyLen);
	}

	public abstract byte[] RecoverKeyData(int encAlgorithm, byte[] key, byte[] iv, byte[] aad, byte[] keyData, int keyOff, int keyLen);
}
