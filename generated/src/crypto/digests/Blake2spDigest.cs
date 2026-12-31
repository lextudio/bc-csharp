namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class Blake2spDigest : IExtendedDigest {
	private int bufferPos = 0;

	// a value from 0 up to BLOCK_LENGTH_BYTES
	private int keyLength = 0;

	// 0 - 32 bytes
	private int digestLength;

	// 0 - 32 bytes
	private int fanout;

	// 0-255
	private int depth;

	// 0-255
	private int nodeOffset = 0;

	private long innerHashLength;

	private Blake2sDigest[] S = new Blake2sDigest[8];

	private Blake2sDigest root;

	private byte[] buffer = null;

	private byte[] salt = null;

	private byte[] param = null;

	private byte[] key = null;

	private const int BLAKE2S_BLOCKBYTES = 64;

	private const int BLAKE2S_KEYBYTES = 32;

	private const int BLAKE2S_OUTBYTES = 32;

	private const int PARALLELISM_DEGREE = 8;

	private readonly byte[] singleByte = new byte[1];

	public Blake2spDigest(byte[] key) {
		param = new byte[32];
		buffer = new byte[8 * BLAKE2S_BLOCKBYTES];
		Init(key);
	}

	public virtual string AlgorithmName {
		get {
			return "BLAKE2sp";
		}
	}

	public virtual int GetDigestSize() {
		return digestLength;
	}

	public virtual void Update(byte @in) {
		singleByte[0] = @in;
		BlockUpdate(singleByte, 0, 1);
	}

	public virtual void BlockUpdate(byte[] message, int offset, int len) {
		int left = bufferPos;
		int remainingLength = 8 * BLAKE2S_BLOCKBYTES - left;
		if (left != 0 && len >= remainingLength) {
			JavaSystem.Arraycopy(message, offset, buffer, left, remainingLength);
			for (int i = 0; i < PARALLELISM_DEGREE; i++) {
				S[i].BlockUpdate(buffer, i * BLAKE2S_BLOCKBYTES, BLAKE2S_BLOCKBYTES);
			}
			offset += remainingLength;
			len -= remainingLength;
			left = 0;
		}
		//TODO: make threads run each iteration
		for (int i = 0; i < PARALLELISM_DEGREE; i++) {
			int inlen = len;
			int inOffset = offset;
			inOffset += i * BLAKE2S_BLOCKBYTES;
			while (inlen >= PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES) {
				S[i].BlockUpdate(message, inOffset, BLAKE2S_BLOCKBYTES);
				inOffset += PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES;
				inlen -= PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES;
			}
		}
		offset += len - len % (PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES);
		len %= PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES;
		if (len > 0) {
			JavaSystem.Arraycopy(message, offset, buffer, left, len);
		}
		bufferPos = left + len;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		byte[][] hash = Arrays.New<byte>(PARALLELISM_DEGREE, BLAKE2S_OUTBYTES);
		int remainingLength = 0;
		// left bytes of buffer
		for (int i = 0; i < PARALLELISM_DEGREE; i++) {
			if (bufferPos > i * BLAKE2S_BLOCKBYTES) {
				remainingLength = bufferPos - i * BLAKE2S_BLOCKBYTES;
				if (remainingLength > BLAKE2S_BLOCKBYTES) {
					remainingLength = BLAKE2S_BLOCKBYTES;
				}
				S[i].BlockUpdate(buffer, i * BLAKE2S_BLOCKBYTES, remainingLength);
			}
			S[i].DoFinal(hash[i], 0);
		}
		for (int i = 0; i < PARALLELISM_DEGREE; i++) {
			root.BlockUpdate(hash[i], 0, BLAKE2S_OUTBYTES);
		}
		int length = root.DoFinal(@out, outOff);
		Reset();
		return length;
	}

	public virtual void Reset() {
		bufferPos = 0;
		digestLength = 32;
		// init root
		root.Reset();
		for (int i = 0; i < PARALLELISM_DEGREE; i++) {
			S[i].Reset();
		}
		root.SetAsLastNode();
		S[PARALLELISM_DEGREE - 1].SetAsLastNode();
		if (key != null) {
			byte[] block = new byte[BLAKE2S_BLOCKBYTES];
			JavaSystem.Arraycopy(key, 0, block, 0, keyLength);
			for (int i = 0; i < PARALLELISM_DEGREE; i++) {
				S[i].BlockUpdate(block, 0, BLAKE2S_BLOCKBYTES);
			}
		}
	}

	public virtual int ByteLength {
		get {
			return BLAKE2S_BLOCKBYTES;
		}
	}

	// initializes parameters
	private void Init(byte[] key) {
		if (key != null && key.Length > 0) {
			keyLength = key.Length;
			if (keyLength > BLAKE2S_KEYBYTES) {
				throw new System.ArgumentException("Keys > 32 bytes are not supported");
			}
			this.key = global::Org.BouncyCastle.Utilities.Arrays.Clone(key);
		}
		bufferPos = 0;
		digestLength = 32;
		// init root
		fanout = PARALLELISM_DEGREE;
		depth = 2;
		innerHashLength = BLAKE2S_OUTBYTES;
		param[0] = (byte)digestLength;
		param[1] = (byte)keyLength;
		param[2] = (byte)fanout;
		param[3] = (byte)depth;
		Pack.IntToLittleEndian(0, param, 8);
		param[14] = 1;
		// node depth
		param[15] = (byte)innerHashLength;
		root = new Blake2sDigest(null, param);
		// init leaf
		//        param[0] = (byte) digestLength;
		Pack.IntToLittleEndian(nodeOffset, param, 8);
		param[14] = 0;
		// node depth
		for (int i = 0; i < PARALLELISM_DEGREE; i++) {
			Pack.IntToLittleEndian(i, param, 8);
			S[i] = new Blake2sDigest(null, param);
		}
		root.SetAsLastNode();
		S[PARALLELISM_DEGREE - 1].SetAsLastNode();
		if (key != null && keyLength > 0) {
			byte[] block = new byte[BLAKE2S_BLOCKBYTES];
			JavaSystem.Arraycopy(key, 0, block, 0, keyLength);
			for (int i = 0; i < PARALLELISM_DEGREE; i++) {
				S[i].BlockUpdate(block, 0, BLAKE2S_BLOCKBYTES);
			}
		}
	}
}
