namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;

internal partial class HarakaSXof : HarakaSBase {
	public virtual string AlgorithmName {
		get {
			return "Haraka-S";
		}
	}

	public HarakaSXof(byte[] pkSeed) {
		byte[] buf = new byte[640];
		BlockUpdate(pkSeed, 0, pkSeed.Length);
		OutputFinal(buf, 0, buf.Length);
		haraka512_rc = Arrays.New<long>(10, 8);
		haraka256_rc = Arrays.New<int>(10, 8);
		for (int i = 0; i < 10; ++i) {
			InterleaveConstant32((uint[])(object)(haraka256_rc[i]), buf, i << 5);
			InterleaveConstant((ulong[])(object)(haraka512_rc[i]), buf, i << 6);
		}
	}

	public virtual void BlockUpdate(byte[] input, int inOff, int len) {
		int i = inOff;
		int j;
		int loop = (len + off) >> 5;
		for (j = 0; j < loop; ++j) {
			while (off < 32) {
				buffer[off++] ^= input[i++];
			}
			Haraka512Perm(buffer);
			off = 0;
		}
		while (i < inOff + len) {
			buffer[off++] ^= input[i++];
		}
	}

	public virtual void Update(byte input) {
		buffer[off++] ^= input;
		if (off == 32) {
			Haraka512Perm(buffer);
			off = 0;
		}
	}

	public virtual int OutputFinal(byte[] @out, int outOff, int len) {
		int outLen = len;
		//Finalize
		buffer[off] = unchecked((byte)(buffer[off] ^ (0x1F)));
		buffer[31] = unchecked((byte)(buffer[31] ^ (128)));
		//Squeeze
		while (len >= 32) {
			Haraka512Perm(buffer);
			JavaSystem.Arraycopy(buffer, 0, @out, outOff, 32);
			outOff += 32;
			len -= 32;
		}
		if (len > 0) {
			Haraka512Perm(buffer);
			JavaSystem.Arraycopy(buffer, 0, @out, outOff, len);
		}
		Reset();
		return outLen;
	}
}
