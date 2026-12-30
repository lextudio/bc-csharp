namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * AIMER signature structure
 */
internal partial class AIMerSignature {
	internal readonly byte[] salt;

	// AIMER_SALT_SIZE bytes
	internal readonly byte[] h_1;

	// AIMER_COMMIT_SIZE bytes
	internal readonly byte[] h_2;

	// AIMER_COMMIT_SIZE bytes
	internal readonly Proof[] proofs;

	// AIMER_T proofs
	public AIMerSignature(byte[] sig, AIMerParameters @params) {
		this.salt = Arrays.CopyOf(sig, @params.GetAimerSaltSize());
		int sigOff = salt.Length;
		this.h_1 = Arrays.CopyOfRange(sig, sigOff, sigOff + @params.GetAimerCommitSize());
		sigOff += this.h_1.Length;
		this.h_2 = Arrays.CopyOfRange(sig, sigOff, sigOff + @params.GetAimerCommitSize());
		sigOff += this.h_1.Length;
		this.proofs = new Proof[@params.GetAimerT()];
		int proofSize = Proof.GetByteSize(@params);
		for (int i = 0; i < proofs.Length; i++) {
			this.proofs[i] = new Proof(@params, sig, sigOff);
			sigOff += proofSize;
			// advance offset by the size of one proof
		}
	}

	public AIMerSignature(AIMerParameters @params) {
		this.salt = new byte[@params.GetAimerSaltSize()];
		this.h_1 = new byte[@params.GetAimerCommitSize()];
		this.h_2 = new byte[@params.GetAimerCommitSize()];
		this.proofs = new Proof[@params.GetAimerT()];
		for (int i = 0; i < proofs.Length; i++) {
			this.proofs[i] = new Proof(@params);
		}
	}
}
