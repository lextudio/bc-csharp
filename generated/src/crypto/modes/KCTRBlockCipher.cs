namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using StreamBlockCipher = Org.BouncyCastle.Crypto.StreamBlockCipher;

/// <summary>Implementation of DSTU7624 CTR mode</summary>
public partial class KCtrBlockCipher : StreamBlockCipher {
	private byte[] iv;

	private byte[] ofbV;

	private byte[] ofbOutV;

	private int byteCount;

	private bool initialised;

	private IBlockCipher engine;

	public KCtrBlockCipher(IBlockCipher engine) : base(engine) {
		this.engine = engine;
		this.iv = new byte[engine.GetBlockSize()];
		this.ofbV = new byte[engine.GetBlockSize()];
		this.ofbOutV = new byte[engine.GetBlockSize()];
	}

	public override void Init(bool forEncryption, ICipherParameters @params) {
		this.initialised = true;
		if (@params is ParametersWithIV) {
			ParametersWithIV ivParam = (ParametersWithIV)@params;
			byte[] iv = ivParam.IV;
			int diff = this.iv.Length - iv.Length;
			if (diff < 0) {
				throw new System.ArgumentException("KCTR IV must be at most " + this.iv.Length + " bytes");
			}
			Arrays.Fill(this.iv, unchecked((byte)(0)));
			JavaSystem.Arraycopy(iv, 0, this.iv, diff, iv.Length);
			@params = ivParam.Parameters;
		}
		else {
			throw new System.ArgumentException("invalid parameter passed");
		}
		if (@params != null) {
			engine.Init(true, @params);
		}
		Reset();
	}

	public override string AlgorithmName {
		get {
			return engine.AlgorithmName + "/KCTR";
		}
	}

	public override int GetBlockSize() {
		return engine.GetBlockSize();
	}

	protected internal override byte CalculateByte(byte b) {
		if (byteCount == 0) {
			IncrementCounterAt(0);
			CheckCounter();
			engine.ProcessBlock(ofbV, 0, ofbOutV, 0);
			return (byte)((sbyte)ofbOutV[byteCount++] ^ (sbyte)b);
		}
		byte rv = (byte)((sbyte)ofbOutV[byteCount++] ^ (sbyte)b);
		if (byteCount == ofbV.Length) {
			byteCount = 0;
		}
		return rv;
	}

	public override int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (@in.Length - inOff < GetBlockSize()) {
			throw new DataLengthException("input buffer too short");
		}
		if (@out.Length - outOff < GetBlockSize()) {
			throw new OutputLengthException("output buffer too short");
		}
		ProcessBytes(@in, inOff, GetBlockSize(), @out, outOff);
		return GetBlockSize();
	}

	public override void Reset() {
		if (initialised) {
			engine.ProcessBlock(this.iv, 0, ofbV, 0);
		}
		engine.Reset();
		byteCount = 0;
	}

	private void IncrementCounterAt(int pos) {
		int i = pos;
		while (i < ofbV.Length) {
			if (++ofbV[i++] != 0) {
				break;
			}
		}
	}

	private void CheckCounter() {
		// TODO:
		// if the IV is the same as the blocksize we assume the user knows what they are doing
		//        if (IV.length < ofbV.length)
		//        {
		//            for (int i = 0; i != IV.length; i++)
		//            {
		//                if (ofbV[i] != IV[i])
		//                {
		//                    throw new IllegalStateException("Counter in KCTR mode out of range.");
		//                }
		//            }
		//        }
	}
}
