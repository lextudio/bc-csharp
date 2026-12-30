namespace Org.BouncyCastle.Crypto.Signers.Lms;

using Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using LMOtsParameters = Org.BouncyCastle.Crypto.Parameters.LMOtsParameters;
using LMSigParameters = Org.BouncyCastle.Crypto.Parameters.LMSigParameters;

internal partial class LMOtsPrivateKey {
	private readonly LMOtsParameters parameter;

	private readonly byte[] I;

	private readonly int q;

	private readonly byte[] masterSecret;

	internal LMOtsPrivateKey(LMOtsParameters parameter, byte[] i, int q, byte[] masterSecret) {
		this.parameter = parameter;
		I = i;
		this.q = q;
		this.masterSecret = masterSecret;
	}

	internal virtual LmsContext GetSignatureContext(LMSigParameters sigParams, byte[][] path) {
		byte[] C = new byte[parameter.GetN()];
		SeedDerive derive = GetDerivationFunction();
		derive.SetJ(LM_Ots.SEED_RANDOMISER_INDEX);
		// This value from reference impl.
		derive.DeriveSeed(C, false);
		IDigest ctx = DigestUtil.GetDigest(parameter);
		LmsUtils.ByteArray(this.GetI(), ctx);
		LmsUtils.U32str(this.GetQ(), ctx);
		LmsUtils.U16str(LM_Ots.D_MESG, ctx);
		LmsUtils.ByteArray(C, ctx);
		return new LmsContext(this, sigParams, ctx, C, path);
	}

	internal virtual SeedDerive GetDerivationFunction() {
		SeedDerive derive = new SeedDerive(I, masterSecret, DigestUtil.GetDigest(parameter));
		derive.SetQ(q);
		return derive;
	}

	internal virtual LMOtsPublicKey GeneratePublicKey() {
		byte[] K = LM_Ots.Lms_ots_generatePublicKey(parameter, I, q, masterSecret);
		return new LMOtsPublicKey(parameter, I, q, K);
	}

	internal virtual LMOtsParameters GetParameter() {
		return parameter;
	}

	internal virtual byte[] GetI() {
		return I;
	}

	internal virtual int GetQ() {
		return q;
	}
}
