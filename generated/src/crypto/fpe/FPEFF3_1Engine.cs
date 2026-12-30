namespace Org.BouncyCastle.Crypto.Fpe;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using FpeParameters = Org.BouncyCastle.Crypto.Parameters.FpeParameters;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using Properties = Org.BouncyCastle.Utilities.Properties;

/*
 * NIST SP 800-38G, FF3-1 format preserving encryption.
 */
public partial class FpeFf3_1Engine : FpeEngine {
	/*
	 * Base constructor - the engine will use AES.
	 */
	public FpeFf3_1Engine() : this(AesEngine.NewInstance()) {
	}

	/*
	 * Build the engine using the specified 128 bit block cipher.
	 *
	 * @param baseCipher cipher to base the FPE algorithm on.
	 */
	public FpeFf3_1Engine(IBlockCipher baseCipher) : base(baseCipher) {
		if (baseCipher.GetBlockSize() != 16) {
			throw new System.ArgumentException("base cipher needs to be 128 bits");
		}
		if (Properties.IsOverrideSet(SP80038G.FPE_DISABLED)) {
			throw new System.InvalidOperationException("FPE disabled");
		}
	}

	public override void Init(bool forEncryption, ICipherParameters parameters) {
		this.forEncryption = forEncryption;
		this.fpeParameters = (FpeParameters)parameters;
		baseCipher.Init(!fpeParameters.IsUsingInverseFunction(), fpeParameters.Key.Reverse());
		if (fpeParameters.GetTweak().Length != 7) {
			throw new System.ArgumentException("tweak should be 56 bits");
		}
	}

	public override string GetAlgorithmName() {
		return "FF3-1";
	}

	protected override int EncryptBlock(byte[] inBuf, int inOff, int length, byte[] outBuf, int outOff) {
		byte[] enc;
		if (fpeParameters.Radix > 256) {
			enc = FpeEngine.ToByteArray(SP80038G.EncryptFF3_1w(baseCipher, fpeParameters.GetRadixConverter(), fpeParameters.GetTweak(), FpeEngine.ToShortArray(inBuf), inOff, length / 2));
		}
		else {
			enc = SP80038G.EncryptFF3_1(baseCipher, fpeParameters.GetRadixConverter(), fpeParameters.GetTweak(), inBuf, inOff, length);
		}
		JavaSystem.Arraycopy(enc, 0, outBuf, outOff, length);
		return length;
	}

	protected override int DecryptBlock(byte[] inBuf, int inOff, int length, byte[] outBuf, int outOff) {
		byte[] dec;
		if (fpeParameters.Radix > 256) {
			dec = FpeEngine.ToByteArray(SP80038G.DecryptFF3_1w(baseCipher, fpeParameters.GetRadixConverter(), fpeParameters.GetTweak(), FpeEngine.ToShortArray(inBuf), inOff, length / 2));
		}
		else {
			dec = SP80038G.DecryptFF3_1(baseCipher, fpeParameters.GetRadixConverter(), fpeParameters.GetTweak(), inBuf, inOff, length);
		}
		JavaSystem.Arraycopy(dec, 0, outBuf, outOff, length);
		return length;
	}
}
