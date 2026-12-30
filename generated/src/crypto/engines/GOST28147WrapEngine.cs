namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Gost28147Mac = Org.BouncyCastle.Crypto.Macs.Gost28147Mac;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IWrapper = Org.BouncyCastle.Crypto.IWrapper;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using ParametersWithUkm = Org.BouncyCastle.Crypto.Parameters.ParametersWithUkm;

public partial class Gost28147WrapEngine : IWrapper {
	private Gost28147Engine cipher = new Gost28147Engine();

	private Gost28147Mac mac = new Gost28147Mac();

	public virtual void Init(bool forWrapping, ICipherParameters param) {
		/*
		 * The random is stripped on both sides of the UKM on purpose: UKM(Random(..)) is the documented
		 * order, and Random(UKM(..)) is the earlier one, kept for existing callers. Not a pattern to copy -
		 * see the org.bouncycastle.crypto.params package documentation. CryptoProWrapEngine does the same.
		 */
		if (param is ParametersWithRandom) {
			ParametersWithRandom pr = (ParametersWithRandom)param;
			param = pr.Parameters;
		}
		ParametersWithUkm pU = (ParametersWithUkm)param;
		ICipherParameters kParam = pU.Parameters;
		if (kParam is ParametersWithRandom) {
			kParam = ((ParametersWithRandom)kParam).Parameters;
		}
		cipher.Init(forWrapping, kParam);
		mac.Init(new ParametersWithIV(kParam, pU.GetUkm()));
	}

	public virtual string AlgorithmName {
		get {
			return "GOST28147Wrap";
		}
	}

	public virtual byte[] Wrap(byte[] input, int inOff, int inLen) {
		mac.BlockUpdate(input, inOff, inLen);
		byte[] wrappedKey = new byte[inLen + mac.GetMacSize()];
		cipher.ProcessBlock(input, inOff, wrappedKey, 0);
		cipher.ProcessBlock(input, inOff + 8, wrappedKey, 8);
		cipher.ProcessBlock(input, inOff + 16, wrappedKey, 16);
		cipher.ProcessBlock(input, inOff + 24, wrappedKey, 24);
		mac.DoFinal(wrappedKey, inLen);
		return wrappedKey;
	}

	public virtual byte[] Unwrap(byte[] input, int inOff, int inLen) {
		// unwrap decrypts four fixed 8-byte blocks (32 bytes) of key material and reads a trailing MAC;
		// reject an input too short for that rather than underflow decKey (NegativeArraySizeException)
		// or over-read the MAC (AIOOBE) past the declared throws InvalidCipherTextException.
		if (inLen < 32 + mac.GetMacSize()) {
			throw new InvalidCipherTextException("unwrap data too short");
		}
		byte[] decKey = new byte[inLen - mac.GetMacSize()];
		cipher.ProcessBlock(input, inOff, decKey, 0);
		cipher.ProcessBlock(input, inOff + 8, decKey, 8);
		cipher.ProcessBlock(input, inOff + 16, decKey, 16);
		cipher.ProcessBlock(input, inOff + 24, decKey, 24);
		byte[] macResult = new byte[mac.GetMacSize()];
		mac.BlockUpdate(decKey, 0, decKey.Length);
		mac.DoFinal(macResult, 0);
		byte[] macExpected = new byte[mac.GetMacSize()];
		JavaSystem.Arraycopy(input, inOff + inLen - 4, macExpected, 0, mac.GetMacSize());
		if (!Arrays.ConstantTimeAreEqual(macResult, macExpected)) {
			throw new System.InvalidOperationException("mac mismatch");
		}
		return decKey;
	}
}
