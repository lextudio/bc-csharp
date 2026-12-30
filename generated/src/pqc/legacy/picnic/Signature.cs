namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;

internal partial class Signature {
	internal readonly byte[] challengeBits;

	internal readonly byte[] salt;

	internal readonly Signature.Proof[] proofs;

	internal Signature(PicnicEngine engine) {
		salt = new byte[PicnicEngine.saltSizeBytes];
		challengeBits = new byte[Utils.NumBytes(engine.numMPCRounds * 2)];
		proofs = new Signature.Proof[engine.numMPCRounds];
		for (int i = 0; i < proofs.Length; i++) {
			proofs[i] = new Signature.Proof(engine);
		}
	}

	public partial class Proof {
		internal readonly byte[] seed1;

		internal readonly byte[] seed2;

		internal readonly int[] inputShare;

		// Input share of the party which does not derive it from the seed (not included if challenge is 0)
		internal readonly byte[] communicatedBits;

		internal readonly byte[] view3Commitment;

		internal readonly byte[] view3UnruhG;

		// we include the max length, but we will only serialize the bytes we use
		internal Proof(PicnicEngine engine) {
			seed1 = new byte[engine.seedSizeBytes];
			seed2 = new byte[engine.seedSizeBytes];
			inputShare = new int[engine.stateSizeWords];
			communicatedBits = new byte[engine.andSizeBytes];
			view3Commitment = new byte[engine.digestSizeBytes];
			if (engine.UnruhGWithInputBytes > 0) {
				view3UnruhG = new byte[engine.UnruhGWithInputBytes];
			}
			else {
				view3UnruhG = null;
			}
		}
	}
}
