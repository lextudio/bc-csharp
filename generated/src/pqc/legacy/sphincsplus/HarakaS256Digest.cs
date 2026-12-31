namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

/// <summary>Haraka-512 v2, https://eprint.iacr.org/2016/098.pdf</summary>
/// <remarks>
/// Haraka512-256 with reference to Python Reference Impl from: https://github.com/sphincs/sphincsplus
/// </remarks>
internal partial class HarakaS256Digest : HarakaSBase, IDigest {
	public HarakaS256Digest(HarakaSXof @base) {
		haraka256_rc = @base.haraka256_rc;
	}

	public virtual string AlgorithmName {
		get {
			return "HarakaS-256";
		}
	}

	public virtual int GetDigestSize() {
		return 32;
	}

	public virtual void Update(byte @in) {
		if (off > 32 - 1) {
			throw new System.ArgumentException("total input cannot be more than 32 bytes");
		}
		buffer[off++] = @in;
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		if (off > 32 - len) {
			throw new System.ArgumentException("total input cannot be more than 32 bytes");
		}
		JavaSystem.Arraycopy(@in, inOff, buffer, off, len);
		off += len;
	}

	public virtual int DoFinal(byte[] output, int outOff) {
		// TODO Check received all 32 bytes of input?
		byte[] s = new byte[32];
		Haraka256Perm(s);
		HarakaSBase.Xor(s, 0, buffer, 0, output, outOff, 32);
		Reset();
		return output.Length;
	}

	public override void Reset() {
		base.Reset();
	}
}
