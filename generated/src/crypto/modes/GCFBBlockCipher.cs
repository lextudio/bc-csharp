namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using ParametersWithSBox = Org.BouncyCastle.Crypto.Parameters.ParametersWithSBox;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/*
 * An implementation of the GOST CFB mode with CryptoPro key meshing as described in RFC 4357.
 */
public partial class GcfbBlockCipher : StreamBlockCipher {
	private static readonly byte[] C = new byte[] { 0x69, 0x00, 0x72, 0x22, 0x64, unchecked((byte)(0xC9)), 0x04, 0x23, unchecked((byte)(0x8D)), 0x3A, unchecked((byte)(0xDB)), unchecked((byte)(0x96)), 0x46, unchecked((byte)(0xE9)), 0x2A, unchecked((byte)(0xC4)), 0x18, unchecked((byte)(0xFE)), unchecked((byte)(0xAC)), unchecked((byte)(0x94)), 0x00, unchecked((byte)(0xED)), 0x07, 0x12, unchecked((byte)(0xC0)), unchecked((byte)(0x86)), unchecked((byte)(0xDC)), unchecked((byte)(0xC2)), unchecked((byte)(0xEF)), 0x4C, unchecked((byte)(0xA9)), 0x2B };

	private readonly CfbBlockCipher cfbEngine;

	private ParametersWithIV initParams;

	private KeyParameter key;

	private long counter = 0;

	private bool forEncryption;

	public GcfbBlockCipher(IBlockCipher engine) : base(engine) {
		//TODO: Ensure the key size of the engine is 32 bits
		this.cfbEngine = new CfbBlockCipher(engine, engine.GetBlockSize() * 8);
	}

	public override void Init(bool forEncryption, ICipherParameters @params) {
		counter = 0;
		cfbEngine.Init(forEncryption, @params);
		byte[] iv = null;
		this.forEncryption = forEncryption;
		if (@params is ParametersWithIV) {
			ParametersWithIV ivParams = (ParametersWithIV)@params;
			@params = ivParams.Parameters;
			iv = ivParams.GetIV();
		}
		if (@params is ParametersWithRandom) {
			@params = ((ParametersWithRandom)@params).Parameters;
		}
		if (@params is ParametersWithSBox) {
			@params = ((ParametersWithSBox)@params).Parameters;
		}
		key = (KeyParameter)@params;
		/* Pick up key/IV from parameters or most recent parameters */
		if (key == null && initParams != null) {
			key = (KeyParameter)initParams.Parameters;
		}
		if (iv == null && initParams != null) {
			iv = initParams.GetIV();
		}
		else {
			iv = cfbEngine.GetCurrentIV();
		}
		/* Save the initParameters */
		initParams = new ParametersWithIV(key, iv);
	}

	public override string AlgorithmName {
		get {
			string name = cfbEngine.AlgorithmName;
			return name.SubstringTo(0, name.IndexOfOrdinal('/')) + "/G" + name.Substring(name.IndexOfOrdinal('/') + 1);
		}
	}

	public override int GetBlockSize() {
		return cfbEngine.GetBlockSize();
	}

	public override int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		this.ProcessBytes(@in, inOff, cfbEngine.GetBlockSize(), @out, outOff);
		return cfbEngine.GetBlockSize();
	}

	protected internal override byte CalculateByte(byte b) {
		if (counter > 0 && (counter & 1023) == 0) {
			IBlockCipher @base = cfbEngine.GetUnderlyingCipher();
			@base.Init(false, key);
			byte[] nextKey = new byte[32];
			int blockSize = @base.GetBlockSize();
			for (int i = 0; i < nextKey.Length; i += blockSize) {
				@base.ProcessBlock(C, i, nextKey, i);
			}
			key = new KeyParameter(nextKey);
			@base.Init(true, key);
			byte[] iv = cfbEngine.GetCurrentIV();
			@base.ProcessBlock(iv, 0, iv, 0);
			cfbEngine.Init(forEncryption, new ParametersWithIV(key, iv));
		}
		counter++;
		return cfbEngine.CalculateByte(b);
	}

	public override void Reset() {
		counter = 0;
		if (initParams != null) {
			key = (KeyParameter)initParams.Parameters;
			cfbEngine.Init(forEncryption, initParams);
		}
		else {
			cfbEngine.Reset();
		}
	}
}
