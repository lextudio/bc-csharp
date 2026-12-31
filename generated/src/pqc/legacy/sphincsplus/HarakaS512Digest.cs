namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

/// <summary>Haraka-512 v2, https://eprint.iacr.org/2016/098.pdf</summary>
/// <remarks>
/// Haraka512-256 with reference to Python Reference Impl from: https://github.com/sphincs/sphincsplus
/// </remarks>
internal partial class HarakaS512Digest : HarakaSBase, IDigest {
	public HarakaS512Digest(HarakaSXof @base) {
		haraka512_rc = @base.haraka512_rc;
	}

	public virtual string AlgorithmName {
		get {
			return "HarakaS-512";
		}
	}

	public virtual int GetDigestSize() {
		return 32;
	}

	public virtual void Update(byte @in) {
		if (off > 64 - 1) {
			throw new System.ArgumentException("total input cannot be more than 64 bytes");
		}
		buffer[off++] = @in;
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		if (off > 64 - len) {
			throw new System.ArgumentException("total input cannot be more than 64 bytes");
		}
		JavaSystem.Arraycopy(@in, inOff, buffer, off, len);
		off += len;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		// TODO Check received all 64 bytes of input?
		byte[] s = new byte[64];
		Haraka512Perm(s);
		HarakaSBase.Xor(s, 8, buffer, 8, @out, outOff, 8);
		HarakaSBase.Xor(s, 24, buffer, 24, @out, outOff + 8, 16);
		HarakaSBase.Xor(s, 48, buffer, 48, @out, outOff + 24, 8);
		Reset();
		return s.Length;
	}

	public override void Reset() {
		base.Reset();
	}
}
