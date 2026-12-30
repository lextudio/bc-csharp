namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;

internal partial class View {
	internal readonly int[] inputShare;

	internal readonly byte[] communicatedBits;

	internal readonly int[] outputShare;

	public View(PicnicEngine engine) {
		inputShare = new int[engine.stateSizeWords];
		communicatedBits = new byte[engine.andSizeBytes];
		outputShare = new int[engine.stateSizeWords];
	}
}
