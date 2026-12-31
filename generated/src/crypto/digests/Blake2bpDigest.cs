namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class Blake2bpDigest : IExtendedDigest {
	private int bufferPos = 0;

	// a value from 0 up to BLOCK_LENGTH_BYTES
	private int keyLength = 0;

	// 0 - 64 bytes
	private int digestLength;

	// 0 - 64 bytes
	private int fanout;

	// 0-255
	private int depth;

	// 0-255
	private int nodeOffset = 0;

	private long innerHashLength;

	private Blake2bDigest[] S = new Blake2bDigest[4];

	private Blake2bDigest root;

	private byte[] buffer = null;

	private byte[] salt = null;

	private byte[] param = null;

	private byte[] key = null;

	private const int BLAKE2B_BLOCKBYTES = 128;

	private const int BLAKE2B_KEYBYTES = 64;

	private const int BLAKE2B_OUTBYTES = 64;

	private const int PARALLELISM_DEGREE = 4;

	private readonly byte[] singleByte = new byte[1];

	public Blake2bpDigest(byte[] key) {
		param = new byte[64];
		buffer = new byte[512];
		Init(key);
	}

	public virtual string AlgorithmName {
		get {
			return "BLAKE2bp";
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
		int remainingLength = PARALLELISM_DEGREE * BLAKE2B_BLOCKBYTES - left;
		if (left != 0 && len >= remainingLength) {
			JavaSystem.Arraycopy(message, offset, buffer, left, remainingLength);
			for (int i = 0; i < PARALLELISM_DEGREE; i++) {
				S[i].BlockUpdate(buffer, i * BLAKE2B_BLOCKBYTES, BLAKE2B_BLOCKBYTES);
			}
			offset += remainingLength;
			len -= remainingLength;
			left = 0;
		}
		//TODO: make threads run each iteration
		for (int i = 0; i < PARALLELISM_DEGREE; i++) {
			int inlen = len;
			int inOffset = offset;
			inOffset += i * BLAKE2B_BLOCKBYTES;
			while (inlen >= PARALLELISM_DEGREE * BLAKE2B_BLOCKBYTES) {
				S[i].BlockUpdate(message, inOffset, BLAKE2B_BLOCKBYTES);
				inOffset += PARALLELISM_DEGREE * BLAKE2B_BLOCKBYTES;
				inlen -= PARALLELISM_DEGREE * BLAKE2B_BLOCKBYTES;
			}
		}
		offset += len - len % (PARALLELISM_DEGREE * BLAKE2B_BLOCKBYTES);
		len %= PARALLELISM_DEGREE * BLAKE2B_BLOCKBYTES;
		if (len > 0) {
			JavaSystem.Arraycopy(message, offset, buffer, left, len);
		}
		bufferPos = left + len;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		byte[][] hash = Arrays.New<byte>(PARALLELISM_DEGREE, BLAKE2B_OUTBYTES);
		int remainingLength = 0;
		// left bytes of buffer
		for (int i = 0; i < PARALLELISM_DEGREE; i++) {
			if (bufferPos > i * BLAKE2B_BLOCKBYTES) {
				remainingLength = bufferPos - i * BLAKE2B_BLOCKBYTES;
				//                System.out.println("left: " + remainingLength);
				if (remainingLength > BLAKE2B_BLOCKBYTES) {
					remainingLength = BLAKE2B_BLOCKBYTES;
				}
				S[i].BlockUpdate(buffer, i * BLAKE2B_BLOCKBYTES, remainingLength);
			}
			S[i].DoFinal(hash[i], 0);
		}
		for (int i = 0; i < PARALLELISM_DEGREE; i++) {
			root.BlockUpdate(hash[i], 0, BLAKE2B_OUTBYTES);
		}
		int length = root.DoFinal(@out, outOff);
		Reset();
		return length;
	}

	public virtual void Reset() {
		bufferPos = 0;
		digestLength = 64;
		// init root
		root.Reset();
		for (int i = 0; i < PARALLELISM_DEGREE; i++) {
			S[i].Reset();
		}
		root.SetAsLastNode();
		S[PARALLELISM_DEGREE - 1].SetAsLastNode();
		if (key != null) {
			byte[] block = new byte[BLAKE2B_BLOCKBYTES];
			JavaSystem.Arraycopy(key, 0, block, 0, keyLength);
			for (int i = 0; i < PARALLELISM_DEGREE; i++) {
				S[i].BlockUpdate(block, 0, BLAKE2B_BLOCKBYTES);
			}
		}
	}

	public virtual int ByteLength {
		get {
			return BLAKE2B_BLOCKBYTES;
		}
	}

	private void Init(byte[] key) {
		if (key != null && key.Length > 0) {
			keyLength = key.Length;
			if (keyLength > BLAKE2B_KEYBYTES) {
				throw new System.ArgumentException("Keys > 64 bytes are not supported");
			}
			this.key = global::Org.BouncyCastle.Utilities.Arrays.Clone(key);
		}
		bufferPos = 0;
		digestLength = 64;
		// init root
		fanout = PARALLELISM_DEGREE;
		depth = 2;
		innerHashLength = BLAKE2B_OUTBYTES;
		param[0] = (byte)digestLength;
		param[1] = (byte)keyLength;
		param[2] = (byte)fanout;
		param[3] = (byte)depth;
		//        Pack.intToLittleEndian(0, param, 8);
		param[16] = 1;
		// node depth
		param[17] = (byte)innerHashLength;
		root = new Blake2bDigest(null, param);
		// init leaf
		//        param[0] = (byte) digestLength;
		Pack.IntToLittleEndian(nodeOffset, param, 8);
		param[16] = 0;
		// node depth
		for (int i = 0; i < PARALLELISM_DEGREE; i++) {
			Pack.IntToLittleEndian(i, param, 8);
			S[i] = new Blake2bDigest(null, param);
		}
		root.SetAsLastNode();
		S[PARALLELISM_DEGREE - 1].SetAsLastNode();
		if (key != null && keyLength > 0) {
			byte[] block = new byte[BLAKE2B_BLOCKBYTES];
			JavaSystem.Arraycopy(key, 0, block, 0, keyLength);
			for (int i = 0; i < PARALLELISM_DEGREE; i++) {
				S[i].BlockUpdate(block, 0, BLAKE2B_BLOCKBYTES);
			}
		}
	}
}
