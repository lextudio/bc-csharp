namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;

/// <summary>Haraka-256 v2, https://eprint.iacr.org/2016/098.pdf</summary>
/// <remarks>Haraka256-256 with reference to Python Reference Impl from: https://github.com/kste/haraka</remarks>
public partial class Haraka256Digest : HarakaBase {
	private void Mix256(byte[][] s1, byte[][] s2) {
		JavaSystem.Arraycopy(s1[0], 0, s2[0], 0, 4);
		JavaSystem.Arraycopy(s1[1], 0, s2[0], 4, 4);
		JavaSystem.Arraycopy(s1[0], 4, s2[0], 8, 4);
		JavaSystem.Arraycopy(s1[1], 4, s2[0], 12, 4);
		JavaSystem.Arraycopy(s1[0], 8, s2[1], 0, 4);
		JavaSystem.Arraycopy(s1[1], 8, s2[1], 4, 4);
		JavaSystem.Arraycopy(s1[0], 12, s2[1], 8, 4);
		JavaSystem.Arraycopy(s1[1], 12, s2[1], 12, 4);
	}

	private int Haraka256256(byte[] msg, byte[] @out, int outOff) {
		byte[][] s1 = Arrays.New<byte>(2, 16);
		byte[][] s2 = Arrays.New<byte>(2, 16);
		JavaSystem.Arraycopy(msg, 0, s1[0], 0, 16);
		JavaSystem.Arraycopy(msg, 16, s1[1], 0, 16);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[0]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[1]);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[2]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[3]);
		Mix256(s1, s2);
		s1[0] = HarakaBase.AesEnc(s2[0], HarakaBase.RC[4]);
		s1[1] = HarakaBase.AesEnc(s2[1], HarakaBase.RC[5]);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[6]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[7]);
		Mix256(s1, s2);
		s1[0] = HarakaBase.AesEnc(s2[0], HarakaBase.RC[8]);
		s1[1] = HarakaBase.AesEnc(s2[1], HarakaBase.RC[9]);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[10]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[11]);
		Mix256(s1, s2);
		s1[0] = HarakaBase.AesEnc(s2[0], HarakaBase.RC[12]);
		s1[1] = HarakaBase.AesEnc(s2[1], HarakaBase.RC[13]);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[14]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[15]);
		Mix256(s1, s2);
		s1[0] = HarakaBase.AesEnc(s2[0], HarakaBase.RC[16]);
		s1[1] = HarakaBase.AesEnc(s2[1], HarakaBase.RC[17]);
		s1[0] = HarakaBase.AesEnc(s1[0], HarakaBase.RC[18]);
		s1[1] = HarakaBase.AesEnc(s1[1], HarakaBase.RC[19]);
		Mix256(s1, s2);
		Bytes.Xor(16, s2[0], 0, msg, 0, @out, outOff);
		Bytes.Xor(16, s2[1], 0, msg, 16, @out, outOff + 16);
		return HarakaBase.DigestSize;
	}

	private readonly byte[] buffer;

	private int off;

	private readonly CryptoServicePurpose purpose;

	public Haraka256Digest() : this(CryptoServicePurpose.Any) {
	}

	public Haraka256Digest(CryptoServicePurpose purpose) {
		this.purpose = purpose;
		this.buffer = new byte[32];
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, GetDigestSize() * 4, purpose));
	}

	public Haraka256Digest(Haraka256Digest digest) {
		this.purpose = digest.purpose;
		this.buffer = global::Org.BouncyCastle.Utilities.Arrays.Clone(digest.buffer);
		this.off = digest.off;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, GetDigestSize() * 4, purpose));
	}

	public override string AlgorithmName {
		get {
			return "Haraka-256";
		}
	}

	public override void Update(byte @in) {
		if (off > 32 - 1) {
			throw new System.ArgumentException("total input cannot be more than 32 bytes");
		}
		buffer[off++] = @in;
	}

	public override void BlockUpdate(byte[] @in, int inOff, int len) {
		if (off > 32 - len) {
			throw new System.ArgumentException("total input cannot be more than 32 bytes");
		}
		JavaSystem.Arraycopy(@in, inOff, buffer, off, len);
		off += len;
	}

	public override int DoFinal(byte[] @out, int outOff) {
		if (off != 32) {
			throw new System.ArgumentException("input must be exactly 32 bytes");
		}
		if (@out.Length - outOff < 32) {
			throw new System.ArgumentException("output too short to receive digest");
		}
		int rv = Haraka256256(buffer, @out, outOff);
		Reset();
		return rv;
	}

	public override void Reset() {
		off = 0;
		global::Org.BouncyCastle.Utilities.Arrays.Clear(buffer);
	}
}
