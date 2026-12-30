namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using S2k = Org.BouncyCastle.Bcpg.S2k;

public abstract partial class PbeSecretKeyDecryptor {
	private char[] passPhrase;

	private IPgpDigestCalculatorProvider calculatorProvider;

	private IPgps2kCalculator s2kCalculator;

	protected PbeSecretKeyDecryptor(char[] passPhrase, IPgpDigestCalculatorProvider calculatorProvider) : this(passPhrase, calculatorProvider, null) {
	}

	protected PbeSecretKeyDecryptor(char[] passPhrase, IPgpDigestCalculatorProvider calculatorProvider, IPgps2kCalculator s2kCalculator) {
		this.passPhrase = passPhrase;
		this.calculatorProvider = calculatorProvider;
		this.s2kCalculator = s2kCalculator;
	}

	public virtual IPgpDigestCalculator GetChecksumCalculator(int hashAlgorithm) {
		return calculatorProvider.Get(hashAlgorithm);
	}

	public virtual byte[] MakeKeyFromPassPhrase(int keyAlgorithm, S2k s2k) {
		if (s2k == null || s2k.Type != S2k.Argon2) {
			if (s2k == null) {
				return PgpUtilities.MakeKeyFromPassPhrase(new PgpUtilities.HashBasedS2kCalculator(calculatorProvider.Get(IHashAlgorithmTags.MD5)), keyAlgorithm, s2k, passPhrase);
			}
			return PgpUtilities.MakeKeyFromPassPhrase(new PgpUtilities.HashBasedS2kCalculator(calculatorProvider.Get(((int)s2k.HashAlgorithm))), keyAlgorithm, s2k, passPhrase);
		}
		return PgpUtilities.MakeKeyFromPassPhrase(s2kCalculator, keyAlgorithm, s2k, passPhrase);
	}

	public abstract byte[] RecoverKeyData(int encAlgorithm, byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen);

	public abstract byte[] RecoverKeyData(int encAlgorithm, int aeadAlgorithm, byte[] s2kKey, byte[] iv, int packetTag, int keyVersion, byte[] keyData, byte[] pubkeyData);
}
