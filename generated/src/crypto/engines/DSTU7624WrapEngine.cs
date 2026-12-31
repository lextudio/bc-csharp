namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IWrapper = Org.BouncyCastle.Crypto.IWrapper;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

/// <summary>Implementation of DSTU7624 KEY WRAP mode</summary>
public partial class Dstu7624WrapEngine : IWrapper {
	private const int BYTES_IN_INTEGER = 4;

	private bool forWrapping;

	private Dstu7624Engine engine;

	private byte[] B;

	private byte[] intArray;

	private byte[] checkSumArray;

	private byte[] zeroArray;

	private ArrayList<byte[]> Btemp;

	public Dstu7624WrapEngine(int blockBitLength) {
		this.engine = new Dstu7624Engine(blockBitLength);
		this.B = new byte[engine.GetBlockSize() / 2];
		this.checkSumArray = new byte[engine.GetBlockSize()];
		this.zeroArray = new byte[engine.GetBlockSize()];
		this.Btemp = new ArrayList<byte[]>();
		this.intArray = new byte[BYTES_IN_INTEGER];
	}

	public virtual void Init(bool forWrapping, ICipherParameters param) {
		if (param is ParametersWithRandom) {
			param = ((ParametersWithRandom)param).Parameters;
		}
		this.forWrapping = forWrapping;
		if (param is KeyParameter) {
			engine.Init(forWrapping, param);
		}
		else {
			throw new System.ArgumentException("invalid parameters passed to DSTU7624WrapEngine");
		}
	}

	public virtual string AlgorithmName {
		get {
			return "DSTU7624WrapEngine";
		}
	}

	public virtual byte[] Wrap(byte[] @in, int inOff, int inLen) {
		if (!forWrapping) {
			throw new System.InvalidOperationException("not set for wrapping");
		}
		if ((inLen % engine.GetBlockSize()) != 0) {
			//Partial blocks not supported
			throw new DataLengthException("wrap data must be a multiple of " + engine.GetBlockSize() + " bytes");
		}
		if (inLen == 0) {
			throw new DataLengthException("wrap data must be at least one block");
		}
		if (inOff + inLen > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		int n = 2 * (1 + inLen / engine.GetBlockSize());
		/* Defined in DSTU7624 standard */
		int V = (n - 1) * 6;
		/* Defined in DSTU7624 standard */
		byte[] wrappedBuffer = new byte[inLen + engine.GetBlockSize()];
		JavaSystem.Arraycopy(@in, inOff, wrappedBuffer, 0, inLen);
		JavaSystem.Arraycopy(wrappedBuffer, 0, B, 0, engine.GetBlockSize() / 2);
		Btemp.Clear();
		int bHalfBlocksLen = wrappedBuffer.Length - engine.GetBlockSize() / 2;
		int bufOff = engine.GetBlockSize() / 2;
		while (bHalfBlocksLen != 0) {
			byte[] temp = new byte[engine.GetBlockSize() / 2];
			JavaSystem.Arraycopy(wrappedBuffer, bufOff, temp, 0, engine.GetBlockSize() / 2);
			Btemp.Add(temp);
			bHalfBlocksLen -= engine.GetBlockSize() / 2;
			bufOff += engine.GetBlockSize() / 2;
		}
		for (int j = 0; j < V; j++) {
			JavaSystem.Arraycopy(B, 0, wrappedBuffer, 0, engine.GetBlockSize() / 2);
			JavaSystem.Arraycopy(Btemp.Get(0), 0, wrappedBuffer, engine.GetBlockSize() / 2, engine.GetBlockSize() / 2);
			engine.ProcessBlock(wrappedBuffer, 0, wrappedBuffer, 0);
			IntToBytes(j + 1, intArray, 0);
			for (int byteNum = 0; byteNum < BYTES_IN_INTEGER; byteNum++) {
				wrappedBuffer[byteNum + engine.GetBlockSize() / 2] ^= intArray[byteNum];
			}
			JavaSystem.Arraycopy(wrappedBuffer, engine.GetBlockSize() / 2, B, 0, engine.GetBlockSize() / 2);
			for (int i = 2; i < n; i++) {
				JavaSystem.Arraycopy(Btemp.Get(i - 1), 0, Btemp.Get(i - 2), 0, engine.GetBlockSize() / 2);
			}
			JavaSystem.Arraycopy(wrappedBuffer, 0, Btemp.Get(n - 2), 0, engine.GetBlockSize() / 2);
		}
		JavaSystem.Arraycopy(B, 0, wrappedBuffer, 0, engine.GetBlockSize() / 2);
		bufOff = engine.GetBlockSize() / 2;
		for (int i = 0; i < n - 1; i++) {
			JavaSystem.Arraycopy(Btemp.Get(i), 0, wrappedBuffer, bufOff, engine.GetBlockSize() / 2);
			bufOff += engine.GetBlockSize() / 2;
		}
		return wrappedBuffer;
	}

	public virtual byte[] Unwrap(byte[] @in, int inOff, int inLen) {
		if (forWrapping) {
			throw new System.InvalidOperationException("not set for unwrapping");
		}
		if ((inLen % engine.GetBlockSize()) != 0) {
			//Partial blocks not supported
			throw new DataLengthException("unwrap data must be a multiple of " + engine.GetBlockSize() + " bytes");
		}
		if (inOff + inLen > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		// wrapped data is the input plus one check block, so it is at least two blocks
		if (inLen < 2 * engine.GetBlockSize()) {
			throw new InvalidCipherTextException("unwrap data too short");
		}
		int n = 2 * inLen / engine.GetBlockSize();
		int V = (n - 1) * 6;
		byte[] buffer = new byte[inLen];
		JavaSystem.Arraycopy(@in, inOff, buffer, 0, inLen);
		byte[] B = new byte[engine.GetBlockSize() / 2];
		JavaSystem.Arraycopy(buffer, 0, B, 0, engine.GetBlockSize() / 2);
		Btemp.Clear();
		int bHalfBlocksLen = buffer.Length - engine.GetBlockSize() / 2;
		int bufOff = engine.GetBlockSize() / 2;
		while (bHalfBlocksLen != 0) {
			byte[] temp = new byte[engine.GetBlockSize() / 2];
			JavaSystem.Arraycopy(buffer, bufOff, temp, 0, engine.GetBlockSize() / 2);
			Btemp.Add(temp);
			bHalfBlocksLen -= engine.GetBlockSize() / 2;
			bufOff += engine.GetBlockSize() / 2;
		}
		for (int j = 0; j < V; j++) {
			JavaSystem.Arraycopy(Btemp.Get(n - 2), 0, buffer, 0, engine.GetBlockSize() / 2);
			JavaSystem.Arraycopy(B, 0, buffer, engine.GetBlockSize() / 2, engine.GetBlockSize() / 2);
			IntToBytes(V - j, intArray, 0);
			for (int byteNum = 0; byteNum < BYTES_IN_INTEGER; byteNum++) {
				buffer[byteNum + engine.GetBlockSize() / 2] ^= intArray[byteNum];
			}
			engine.ProcessBlock(buffer, 0, buffer, 0);
			JavaSystem.Arraycopy(buffer, 0, B, 0, engine.GetBlockSize() / 2);
			for (int i = 2; i < n; i++) {
				JavaSystem.Arraycopy(Btemp.Get(n - i - 1), 0, Btemp.Get(n - i), 0, engine.GetBlockSize() / 2);
			}
			JavaSystem.Arraycopy(buffer, engine.GetBlockSize() / 2, Btemp.Get(0), 0, engine.GetBlockSize() / 2);
		}
		JavaSystem.Arraycopy(B, 0, buffer, 0, engine.GetBlockSize() / 2);
		bufOff = engine.GetBlockSize() / 2;
		for (int i = 0; i < n - 1; i++) {
			JavaSystem.Arraycopy(Btemp.Get(i), 0, buffer, bufOff, engine.GetBlockSize() / 2);
			bufOff += engine.GetBlockSize() / 2;
		}
		JavaSystem.Arraycopy(buffer, buffer.Length - engine.GetBlockSize(), checkSumArray, 0, engine.GetBlockSize());
		byte[] wrappedBuffer = new byte[buffer.Length - engine.GetBlockSize()];
		if (!Arrays.ConstantTimeAreEqual(checkSumArray, zeroArray)) {
			throw new InvalidCipherTextException("checksum failed");
		}
		else {
			JavaSystem.Arraycopy(buffer, 0, wrappedBuffer, 0, buffer.Length - engine.GetBlockSize());
		}
		return wrappedBuffer;
	}

	private void IntToBytes(int number, byte[] outBytes, int outOff) {
		outBytes[outOff + 3] = (byte)(number >> 24);
		outBytes[outOff + 2] = (byte)(number >> 16);
		outBytes[outOff + 1] = (byte)(number >> 8);
		outBytes[outOff] = (byte)number;
	}
}
