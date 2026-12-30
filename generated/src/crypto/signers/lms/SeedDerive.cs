namespace Org.BouncyCastle.Crypto.Signers.Lms;

using Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

internal partial class SeedDerive {
	private readonly byte[] I;

	private readonly byte[] masterSeed;

	private readonly IDigest digest;

	private int q;

	private int j;

	public SeedDerive(byte[] I, byte[] masterSeed, IDigest digest) {
		this.I = I;
		this.masterSeed = masterSeed;
		this.digest = digest;
	}

	public virtual int GetQ() {
		return q;
	}

	public virtual void SetQ(int q) {
		this.q = q;
	}

	public virtual void SetJ(int j) {
		this.j = j;
	}

	public virtual byte[] GetI() {
		return I;
	}

	public virtual byte[] DeriveSeed(byte[] target, int offset) {
		if (target.Length - offset < digest.GetDigestSize()) {
			throw new System.ArgumentException("target length is less than digest size.");
		}
		digest.BlockUpdate(I, 0, I.Length);
		digest.Update((byte)(q >>> 24));
		digest.Update((byte)(q >>> 16));
		digest.Update((byte)(q >>> 8));
		digest.Update((byte)q);
		digest.Update((byte)(j >>> 8));
		digest.Update((byte)j);
		digest.Update(unchecked((byte)(0xFF)));
		digest.BlockUpdate(masterSeed, 0, masterSeed.Length);
		digest.DoFinal(target, offset);
		// Digest resets here.
		return target;
	}

	public virtual void DeriveSeed(byte[] target, bool incJ) {
		DeriveSeed(target, incJ, 0);
	}

	public virtual void DeriveSeed(byte[] target, bool incJ, int offset) {
		DeriveSeed(target, offset);
		if (incJ) {
			j++;
		}
	}
}
