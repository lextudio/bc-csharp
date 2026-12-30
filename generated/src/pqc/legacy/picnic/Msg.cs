namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;

internal partial class Msg {
	internal byte[][] msgs;

	// One for each player
	internal int pos;

	internal int unopened;

	// Index of the unopened party, or -1 if all parties opened (when signing)
	public Msg(PicnicEngine engine) {
		msgs = Arrays.New<byte>(engine.numMPCParties, engine.andSizeBytes);
		pos = 0;
		unopened = -1;
	}
}
