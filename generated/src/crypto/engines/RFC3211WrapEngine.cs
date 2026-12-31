namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CbcBlockCipher = Org.BouncyCastle.Crypto.Modes.CbcBlockCipher;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IWrapper = Org.BouncyCastle.Crypto.IWrapper;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// an implementation of the RFC 3211 Key Wrap
/// Specification.
/// </summary>
public partial class Rfc3211WrapEngine : IWrapper {
	private CbcBlockCipher engine;

	private ParametersWithIV param;

	private bool forWrapping;

	private SecureRandom rand;

	public Rfc3211WrapEngine(IBlockCipher engine) {
		this.engine = new CbcBlockCipher(engine);
	}

	public virtual void Init(bool forWrapping, ICipherParameters param) {
		this.forWrapping = forWrapping;
		if (param is ParametersWithRandom) {
			ParametersWithRandom p = (ParametersWithRandom)param;
			rand = p.Random;
			if (!(p.Parameters is ParametersWithIV)) {
				throw new System.ArgumentException("RFC3211Wrap requires an IV");
			}
			this.param = (ParametersWithIV)p.Parameters;
		}
		else {
			if (forWrapping) {
				rand = CryptoServicesRegistrar.SecureRandom;
			}
			if (!(param is ParametersWithIV)) {
				throw new System.ArgumentException("RFC3211Wrap requires an IV");
			}
			this.param = (ParametersWithIV)param;
		}
	}

	public virtual string AlgorithmName {
		get {
			return engine.UnderlyingCipher.AlgorithmName + "/RFC3211Wrap";
		}
	}

	public virtual byte[] Wrap(byte[] @in, int inOff, int inLen) {
		if (!forWrapping) {
			throw new System.InvalidOperationException("not set for wrapping");
		}
		if (inLen > 255 || inLen < 0) {
			throw new System.ArgumentException("input must be from 0 to 255 bytes");
		}
		engine.Init(true, param);
		int blockSize = engine.GetBlockSize();
		byte[] cekBlock;
		if (inLen + 4 < blockSize * 2) {
			cekBlock = new byte[blockSize * 2];
		}
		else {
			cekBlock = new byte[(inLen + 4) % blockSize == 0 ? inLen + 4 : ((inLen + 4) / blockSize + 1) * blockSize];
		}
		cekBlock[0] = (byte)inLen;
		JavaSystem.Arraycopy(@in, inOff, cekBlock, 4, inLen);
		byte[] pad = new byte[cekBlock.Length - (inLen + 4)];
		rand.NextBytes(pad);
		JavaSystem.Arraycopy(pad, 0, cekBlock, inLen + 4, pad.Length);
		cekBlock[1] = (byte)(~(sbyte)cekBlock[4]);
		cekBlock[2] = (byte)(~(sbyte)cekBlock[4 + 1]);
		cekBlock[3] = (byte)(~(sbyte)cekBlock[4 + 2]);
		for (int i = 0; i < cekBlock.Length; i += blockSize) {
			engine.ProcessBlock(cekBlock, i, cekBlock, i);
		}
		for (int i = 0; i < cekBlock.Length; i += blockSize) {
			engine.ProcessBlock(cekBlock, i, cekBlock, i);
		}
		return cekBlock;
	}

	public virtual byte[] Unwrap(byte[] @in, int inOff, int inLen) {
		if (forWrapping) {
			throw new System.InvalidOperationException("not set for unwrapping");
		}
		int blockSize = engine.GetBlockSize();
		if (inLen < 2 * blockSize) {
			throw new InvalidCipherTextException("input too short");
		}
		byte[] cekBlock = new byte[inLen];
		byte[] iv = new byte[blockSize];
		JavaSystem.Arraycopy(@in, inOff, cekBlock, 0, inLen);
		JavaSystem.Arraycopy(@in, inOff, iv, 0, iv.Length);
		engine.Init(false, new ParametersWithIV(param.Parameters, iv));
		for (int i = blockSize; i < cekBlock.Length; i += blockSize) {
			engine.ProcessBlock(cekBlock, i, cekBlock, i);
		}
		JavaSystem.Arraycopy(cekBlock, cekBlock.Length - iv.Length, iv, 0, iv.Length);
		engine.Init(false, new ParametersWithIV(param.Parameters, iv));
		engine.ProcessBlock(cekBlock, 0, cekBlock, 0);
		engine.Init(false, param);
		for (int i = 0; i < cekBlock.Length; i += blockSize) {
			engine.ProcessBlock(cekBlock, i, cekBlock, i);
		}
		bool invalidLength = ((cekBlock[0] & 0xff) > cekBlock.Length - 4);
		byte[] key;
		if (invalidLength) {
			key = new byte[cekBlock.Length - 4];
		}
		else {
			key = new byte[cekBlock[0] & 0xff];
		}
		JavaSystem.Arraycopy(cekBlock, 4, key, 0, key.Length);
		// Note: Using constant time comparison
		int nonEqual = 0;
		for (int i = 0; i != 3; i++) {
			byte check = (byte)(~(sbyte)cekBlock[1 + i]);
			nonEqual |= ((sbyte)check ^ (sbyte)cekBlock[4 + i]);
		}
		Arrays.Clear(cekBlock);
		if (nonEqual != 0 | invalidLength) {
			throw new InvalidCipherTextException("wrapped key corrupted");
		}
		return key;
	}
}
