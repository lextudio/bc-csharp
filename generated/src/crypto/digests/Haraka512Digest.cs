namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;

/// <summary>Haraka-512 v2, https://eprint.iacr.org/2016/098.pdf</summary>
/// <remarks>Haraka512-256 with reference to Python Reference Impl from: https://github.com/kste/haraka</remarks>
public partial class Haraka512Digest : HarakaBase {
	private readonly byte[] buffer;

	private int off;

	private readonly CryptoServicePurpose purpose;

	public Haraka512Digest() : this(CryptoServicePurpose.Any) {
	}

	public Haraka512Digest(CryptoServicePurpose purpose) {
		this.purpose = purpose;
		this.buffer = new byte[64];
	}

	public Haraka512Digest(Haraka512Digest digest) {
		this.purpose = digest.purpose;
		this.buffer = global::Org.BouncyCastle.Utilities.Arrays.Clone(digest.buffer);
		this.off = digest.off;
	}

	private void Mix512(byte[][] s1, byte[][] s2) {
		JavaSystem.Arraycopy(s1[0], 12, s2[0], 0, 4);
		JavaSystem.Arraycopy(s1[2], 12, s2[0], 4, 4);
		JavaSystem.Arraycopy(s1[1], 12, s2[0], 8, 4);
		JavaSystem.Arraycopy(s1[3], 12, s2[0], 12, 4);
		JavaSystem.Arraycopy(s1[2], 0, s2[1], 0, 4);
		JavaSystem.Arraycopy(s1[0], 0, s2[1], 4, 4);
		JavaSystem.Arraycopy(s1[3], 0, s2[1], 8, 4);
		JavaSystem.Arraycopy(s1[1], 0, s2[1], 12, 4);
		JavaSystem.Arraycopy(s1[2], 4, s2[2], 0, 4);
		JavaSystem.Arraycopy(s1[0], 4, s2[2], 4, 4);
		JavaSystem.Arraycopy(s1[3], 4, s2[2], 8, 4);
		JavaSystem.Arraycopy(s1[1], 4, s2[2], 12, 4);
		JavaSystem.Arraycopy(s1[0], 8, s2[3], 0, 4);
		JavaSystem.Arraycopy(s1[2], 8, s2[3], 4, 4);
		JavaSystem.Arraycopy(s1[1], 8, s2[3], 8, 4);
		JavaSystem.Arraycopy(s1[3], 8, s2[3], 12, 4);
	}

	private int Haraka512256(byte[] msg, byte[] @out, int outOff) {
		byte[][] s1 = Arrays.New<byte>(4, 16);
		byte[][] s2 = Arrays.New<byte>(4, 16);
		//-- Unrolled version of above.
		JavaSystem.Arraycopy(msg, 0, s1[0], 0, 16);
		JavaSystem.Arraycopy(msg, 16, s1[1], 0, 16);
		JavaSystem.Arraycopy(msg, 32, s1[2], 0, 16);
		JavaSystem.Arraycopy(msg, 48, s1[3], 0, 16);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[0]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[1]);
		s1[2] = HarakaBase.AesEnc(s1[2], HarakaBase.RC[2]);
		s1[3] = HarakaBase.AesEnc(s1[3], HarakaBase.RC[3]);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[4]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[5]);
		s1[2] = HarakaBase.AesEnc(s1[2], HarakaBase.RC[6]);
		s1[3] = HarakaBase.AesEnc(s1[3], HarakaBase.RC[7]);
		Mix512(s1, s2);
		s1[0] = HarakaBase.AesEnc(s2[0], HarakaBase.RC[8]);
		s1[1] = HarakaBase.AesEnc(s2[1], HarakaBase.RC[9]);
		s1[2] = HarakaBase.AesEnc(s2[2], HarakaBase.RC[10]);
		s1[3] = HarakaBase.AesEnc(s2[3], HarakaBase.RC[11]);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[12]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[13]);
		s1[2] = HarakaBase.AesEnc(s1[2], HarakaBase.RC[14]);
		s1[3] = HarakaBase.AesEnc(s1[3], HarakaBase.RC[15]);
		Mix512(s1, s2);
		s1[0] = HarakaBase.AesEnc(s2[0], HarakaBase.RC[16]);
		s1[1] = HarakaBase.AesEnc(s2[1], HarakaBase.RC[17]);
		s1[2] = HarakaBase.AesEnc(s2[2], HarakaBase.RC[18]);
		s1[3] = HarakaBase.AesEnc(s2[3], HarakaBase.RC[19]);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[20]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[21]);
		s1[2] = HarakaBase.AesEnc(s1[2], HarakaBase.RC[22]);
		s1[3] = HarakaBase.AesEnc(s1[3], HarakaBase.RC[23]);
		Mix512(s1, s2);
		s1[0] = HarakaBase.AesEnc(s2[0], HarakaBase.RC[24]);
		s1[1] = HarakaBase.AesEnc(s2[1], HarakaBase.RC[25]);
		s1[2] = HarakaBase.AesEnc(s2[2], HarakaBase.RC[26]);
		s1[3] = HarakaBase.AesEnc(s2[3], HarakaBase.RC[27]);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[28]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[29]);
		s1[2] = HarakaBase.AesEnc(s1[2], HarakaBase.RC[30]);
		s1[3] = HarakaBase.AesEnc(s1[3], HarakaBase.RC[31]);
		Mix512(s1, s2);
		s1[0] = HarakaBase.AesEnc(s2[0], HarakaBase.RC[32]);
		s1[1] = HarakaBase.AesEnc(s2[1], HarakaBase.RC[33]);
		s1[2] = HarakaBase.AesEnc(s2[2], HarakaBase.RC[34]);
		s1[3] = HarakaBase.AesEnc(s2[3], HarakaBase.RC[35]);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[36]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[37]);
		s1[2] = HarakaBase.AesEnc(s1[2], HarakaBase.RC[38]);
		s1[3] = HarakaBase.AesEnc(s1[3], HarakaBase.RC[39]);
		Mix512(s1, s2);
		Bytes.Xor(16, s2[0], 0, msg, 0, s1[0], 0);
		Bytes.Xor(16, s2[1], 0, msg, 16, s1[1], 0);
		Bytes.Xor(16, s2[2], 0, msg, 32, s1[2], 0);
		Bytes.Xor(16, s2[3], 0, msg, 48, s1[3], 0);
		JavaSystem.Arraycopy(s1[0], 8, @out, outOff, 8);
		JavaSystem.Arraycopy(s1[1], 8, @out, outOff + 8, 8);
		JavaSystem.Arraycopy(s1[2], 0, @out, outOff + 16, 8);
		JavaSystem.Arraycopy(s1[3], 0, @out, outOff + 24, 8);
		return HarakaBase.DigestSize;
	}

	public override string AlgorithmName {
		get {
			return "Haraka-512";
		}
	}

	public override void Update(byte @in) {
		if (off > 64 - 1) {
			throw new System.ArgumentException("total input cannot be more than 64 bytes");
		}
		buffer[off++] = @in;
	}

	public override void BlockUpdate(byte[] @in, int inOff, int len) {
		if (off > 64 - len) {
			throw new System.ArgumentException("total input cannot be more than 64 bytes");
		}
		JavaSystem.Arraycopy(@in, inOff, buffer, off, len);
		off += len;
	}

	public override int DoFinal(byte[] @out, int outOff) {
		if (off != 64) {
			throw new System.ArgumentException("input must be exactly 64 bytes");
		}
		if (@out.Length - outOff < 32) {
			throw new System.ArgumentException("output too short to receive digest");
		}
		int rv = Haraka512256(buffer, @out, outOff);
		Reset();
		return rv;
	}

	public override void Reset() {
		off = 0;
		global::Org.BouncyCastle.Utilities.Arrays.Clear(buffer);
	}
}
