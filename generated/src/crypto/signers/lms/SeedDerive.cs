namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

public partial class SeedDerive {
	private readonly byte[] I_;

	private readonly byte[] masterSeed;

	private readonly IDigest digest;

	private int q;

	private int j;

	public SeedDerive(byte[] I, byte[] masterSeed, IDigest digest) {
		this.I_ = I;
		this.masterSeed = masterSeed;
		this.digest = digest;
	}

	public virtual int Q {
		get {
			return q;
		}
	}

	public virtual void SetQ(int q) {
		this.q = q;
	}

	public virtual void SetJ(int j) {
		this.j = j;
	}

	public virtual byte[] I {
		get {
			return I_;
		}
	}

	public virtual byte[] DeriveSeed(byte[] target, int offset) {
		if (target.Length - offset < digest.GetDigestSize()) {
			throw new System.ArgumentException("target length is less than digest size.");
		}
		digest.BlockUpdate(I_, 0, I_.Length);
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
