namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

public partial class LMOtsPrivateKey {
	private readonly LMOtsParameters parameter;

	private readonly byte[] I_;

	private readonly int q;

	private readonly byte[] masterSecret;

	internal LMOtsPrivateKey(LMOtsParameters parameter, byte[] i, int q, byte[] masterSecret) {
		this.parameter = parameter;
		I_ = i;
		this.q = q;
		this.masterSecret = masterSecret;
	}

	public virtual LmsContext GetSignatureContext(LMSigParameters sigParams, byte[][] path) {
		byte[] C = new byte[parameter.N];
		SeedDerive derive = GetDerivationFunction();
		derive.SetJ(LMOts.SEED_RANDOMISER_INDEX);
		// This value from reference impl.
		derive.DeriveSeed(C, false);
		IDigest ctx = DigestUtil.GetDigest(parameter);
		LmsUtilities.ByteArray(this.I, ctx);
		LmsUtilities.U32Str(this.Q, ctx);
		LmsUtilities.U16Str(LMOts.D_MESG, ctx);
		LmsUtilities.ByteArray(C, ctx);
		return new LmsContext(this, sigParams, ctx, C, path);
	}

	internal virtual SeedDerive GetDerivationFunction() {
		SeedDerive derive = new SeedDerive(I_, masterSecret, DigestUtil.GetDigest(parameter));
		derive.SetQ(q);
		return derive;
	}

	internal virtual LMOtsPublicKey GeneratePublicKey() {
		byte[] K = LMOts.LmsOtsGeneratePublicKey(parameter, I_, q, masterSecret);
		return new LMOtsPublicKey(parameter, I_, q, K);
	}

	internal virtual LMOtsParameters GetParameter() {
		return parameter;
	}

	public virtual byte[] I {
		get {
			return I_;
		}
	}

	public virtual int Q {
		get {
			return q;
		}
	}
}
